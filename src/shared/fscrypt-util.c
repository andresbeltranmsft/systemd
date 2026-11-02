/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <linux/fscrypt.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/xattr.h>

#include "alloc-util.h"
#include "crypto-util.h"
#include "errno-util.h"
#include "extract-word.h"
#include "fscrypt-util.h"
#include "hexdecoct.h"
#include "log.h"
#include "memory-util.h"
#include "parse-util.h"
#include "random-util.h"
#include "stdio-util.h"
#include "string-util.h"

int fscrypt_create_policy_v2(
                int dir_fd,
                const struct iovec *volume_key,
                struct fscrypt_key_specifier *ret_spec) {

        struct fscrypt_policy_v2 policy_v2 = {
                .version = FSCRYPT_POLICY_V2,
                .contents_encryption_mode = FSCRYPT_MODE_AES_256_XTS,
                .filenames_encryption_mode = FSCRYPT_MODE_AES_256_CTS,
                .flags = FSCRYPT_POLICY_FLAGS_PAD_32,
        };
        int r;

        assert(dir_fd >= 0);
        assert(iovec_is_set(volume_key));
        assert(ret_spec);

        /* Derive the identifier locally first so we know what to remove on failure paths below, and so
         * fscrypt_v2_ioctl_add can verify the kernel agrees with us. */
        r = compute_fscrypt_key_identifier_v2(volume_key, policy_v2.master_key_identifier);
        if (r < 0)
                return r;

        r = fscrypt_v2_ioctl_add(dir_fd, policy_v2.master_key_identifier, volume_key);
        if (r < 0)
                return r;
        if (r == 0) {
                /* Kernel doesn't understand v2; caller falls back to v1. Zero-init the out param so
                 * the success return (>= 0) leaves it in a defined state per coding style. */
                *ret_spec = (struct fscrypt_key_specifier) {};
                return 0;
        }

        r = RET_NERRNO(ioctl(dir_fd, FS_IOC_SET_ENCRYPTION_POLICY, &policy_v2));
        if (r < 0) {
                (void) fscrypt_v2_ioctl_remove(dir_fd, policy_v2.master_key_identifier);
                return r;
        }

        ret_spec->type = FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER;
        memcpy(ret_spec->u.identifier, policy_v2.master_key_identifier, FSCRYPT_KEY_IDENTIFIER_SIZE);
        return 1;
}

int compute_fscrypt_key_identifier_v2(
                const struct iovec *key,
                uint8_t ret_identifier[static FSCRYPT_KEY_IDENTIFIER_SIZE]) {

        /* HKDF-SHA512 with empty salt and info string "fscrypt\0\x01" (\x01 ==
         * HKDF_CONTEXT_KEY_IDENTIFIER). Mirrors the kernel computation in fs/crypto/hkdf.c. */

        static const uint8_t fscrypt_hkdf_info[] = {
                'f', 's', 'c', 'r', 'y', 'p', 't', 0x00,
                0x01,   /* HKDF_CONTEXT_KEY_IDENTIFIER */
        };
        _cleanup_(iovec_done_erase) struct iovec derived = {};
        int r;

        assert(iovec_is_set(key));
        assert(ret_identifier);

        r = kdf_hkdf_derive(
                        "SHA512",
                        key,
                        /* salt= */ NULL,
                        &IOVEC_MAKE((void*) fscrypt_hkdf_info, sizeof(fscrypt_hkdf_info)),
                        FSCRYPT_KEY_IDENTIFIER_SIZE,
                        &derived);
        if (r < 0)
                return log_error_errno(r, "Failed to derive fscrypt v2 key identifier: %m");

        assert(derived.iov_len == FSCRYPT_KEY_IDENTIFIER_SIZE);
        memcpy(ret_identifier, derived.iov_base, FSCRYPT_KEY_IDENTIFIER_SIZE);
        return 0;
}

/* If 'expected_identifier' is non-NULL, the kernel-computed identifier is compared against it and the call
 * fails (with the key removed again) when they disagree. Returns > 0 on success (key installed), 0 if the
 * kernel/filesystem doesn't understand FS_IOC_ADD_ENCRYPTION_KEY (so callers can probe for v2 support), and
 * a negative errno on any other failure (logged at error level). */
int fscrypt_v2_ioctl_add(
                int dir_fd,
                const uint8_t *expected_identifier,
                const struct iovec *volume_key) {

        _cleanup_free_ struct fscrypt_add_key_arg *arg = NULL;
        size_t arg_size;

        assert(dir_fd >= 0);
        assert(iovec_is_set(volume_key));

        if (volume_key->iov_len > FSCRYPT_MAX_KEY_SIZE)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Volume key too long.");

        arg_size = offsetof(struct fscrypt_add_key_arg, raw) + volume_key->iov_len;
        arg = malloc0(arg_size);
        if (!arg)
                return log_oom();

        CLEANUP_ERASE_PTR(&arg, arg_size);

        arg->key_spec.type = FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER;
        arg->raw_size = volume_key->iov_len;
        memcpy(arg->raw, volume_key->iov_base, volume_key->iov_len);

        if (ioctl(dir_fd, FS_IOC_ADD_ENCRYPTION_KEY, arg) < 0) {
                if (ERRNO_IS_NOT_SUPPORTED(errno))
                        return 0; /* kernel/fs doesn't understand this ioctl; caller decides what to do */
                return log_error_errno(errno, "FS_IOC_ADD_ENCRYPTION_KEY failed: %m");
        }

        if (expected_identifier &&
            memcmp(arg->key_spec.u.identifier, expected_identifier, FSCRYPT_KEY_IDENTIFIER_SIZE) != 0) {
                /* Roll back the unrelated key we just installed. */
                (void) fscrypt_v2_ioctl_remove(dir_fd, arg->key_spec.u.identifier);
                return log_error_errno(SYNTHETIC_ERRNO(EBADMSG),
                                       "Kernel-computed fscrypt v2 identifier did not match policy.");
        }

        log_debug("Added fscrypt v2 master key to filesystem keyring.");
        return 1;
}

/* Returns > 0 on success (key removed), 0 if there was nothing to remove (ENOKEY), and a negative errno on
 * failure. -EBUSY specifically means the kernel only dropped our UID's reference because another user has
 * also claimed the key — the master key is still installed. */
int fscrypt_v2_ioctl_remove(
                int dir_fd,
                const uint8_t identifier[static FSCRYPT_KEY_IDENTIFIER_SIZE]) {

        struct fscrypt_remove_key_arg arg = {
                .key_spec.type = FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER,
        };

        assert(dir_fd >= 0);
        assert(identifier);

        memcpy(arg.key_spec.u.identifier, identifier, FSCRYPT_KEY_IDENTIFIER_SIZE);

        if (ioctl(dir_fd, FS_IOC_REMOVE_ENCRYPTION_KEY, &arg) < 0) {
                if (errno == ENOKEY) /* already gone */
                        return 0;
                return log_error_errno(errno, "FS_IOC_REMOVE_ENCRYPTION_KEY failed: %m");
        }

        if (arg.removal_status_flags & FSCRYPT_KEY_REMOVAL_STATUS_FLAG_FILES_BUSY)
                log_debug("fscrypt v2 master key removal reported files still in use; "
                          "encrypted contents will be inaccessible once the last reference goes away.");
        if (arg.removal_status_flags & FSCRYPT_KEY_REMOVAL_STATUS_FLAG_OTHER_USERS)
                /* The kernel only dropped our UID's reference; another user has also claimed this key,
                 * so the master key remains installed in the filesystem keyring. Surface this to the
                 * caller — on a rollback path this means the key we just added is now stranded. */
                return log_warning_errno(SYNTHETIC_ERRNO(EBUSY),
                                         "fscrypt v2 master key is still claimed by other users; key remains installed.");

        return 1;
}

/* Reads the fscrypt policy on dir_fd into ret_spec, returning the policy version (1 or 2) or:
 *   -ENODATA: the directory is not encrypted
 *   -ENOLINK: the filesystem does not support fscrypt
 * Both of these are returned silently (so callers can probe), every other failure is logged.
 * ret_spec may be NULL for probe-only callers that only need the version/errno. */
int fscrypt_policy_get(int dir_fd, struct fscrypt_key_specifier *ret_spec) {
        struct fscrypt_get_policy_ex_arg ex = {
                .policy_size = sizeof(ex.policy),
        };

        assert(dir_fd >= 0);

        if (ioctl(dir_fd, FS_IOC_GET_ENCRYPTION_POLICY_EX, &ex) < 0) {
                /* Both ENODATA and the "fscrypt unsupported" errno return silently; see the function header. */
                if (errno == ENODATA)
                        return -ENODATA;
                if (ERRNO_IS_NOT_SUPPORTED(errno))
                        return -ENOLINK;
                return log_error_errno(errno, "FS_IOC_GET_ENCRYPTION_POLICY_EX failed: %m");
        }

        if (ex.policy.version == FSCRYPT_POLICY_V1) {
                if (ret_spec) {
                        *ret_spec = (struct fscrypt_key_specifier) {
                                .type = FSCRYPT_KEY_SPEC_TYPE_DESCRIPTOR,
                        };
                        memcpy(ret_spec->u.descriptor, ex.policy.v1.master_key_descriptor,
                               FSCRYPT_KEY_DESCRIPTOR_SIZE);
                }
                return 1;
        }
        if (ex.policy.version == FSCRYPT_POLICY_V2) {
                if (ret_spec) {
                        *ret_spec = (struct fscrypt_key_specifier) {
                                .type = FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER,
                        };
                        memcpy(ret_spec->u.identifier, ex.policy.v2.master_key_identifier,
                               FSCRYPT_KEY_IDENTIFIER_SIZE);
                }
                return 2;
        }

        return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                               "Unsupported fscrypt policy version %u.", ex.policy.version);
}

/* fscrypt key-slot on-disk wrapping
 *
 * Two on-disk slot formats are supported. These are independent of the kernel fscrypt policy version: the
 * slot is just a password-encrypted blob holding the master key. New slots are always written in v2, which
 * improves offline security.
 *
 *   v1 (legacy, read-only):
 *      <salt_b64>:<ciphertext_b64>
 *      KDF: PBKDF2-HMAC-SHA512, 0xFFFF iterations
 *      Cipher: AES-256-CTR, all-zero IV (relies on per-slot random salt for key uniqueness)
 *      Integrity: 64-bit truncated double-SHA512 key descriptor comparison only
 *
 *   v2:
 *      $v2:<iterations_dec>:<salt_b64>:<iv_b64>:<ciphertext_b64>:<tag_b64>
 *      KDF: PBKDF2-HMAC-SHA512, FSCRYPT_SLOT_PBKDF2_ITERATIONS iterations (cost stored per slot)
 *      Cipher: AES-256-GCM with explicit random 96-bit IV and 128-bit authentication tag
 */

#define FSCRYPT_SLOT_PBKDF2_ITERATIONS UINT32_C(600000)
#define FSCRYPT_SLOT_SALT_SIZE 64u
#define FSCRYPT_SLOT_GCM_IV_SIZE 12u
#define FSCRYPT_SLOT_GCM_TAG_SIZE 16u

int fscrypt_slot_set(
                int root_fd,
                const struct iovec *volume_key,
                const char *password,
                uint32_t nr) {

        _cleanup_free_ char *salt_base64 = NULL, *iv_base64 = NULL,
                            *encrypted_base64 = NULL, *tag_base64 = NULL,
                            *joined = NULL;
        char label[STRLEN("trusted.fscrypt_slot") + DECIMAL_STR_MAX(nr) + 1];
        _cleanup_(EVP_CIPHER_CTX_freep) EVP_CIPHER_CTX *context = NULL;
        int r, encrypted_size_out1 = 0, encrypted_size_out2 = 0;
        uint8_t salt[FSCRYPT_SLOT_SALT_SIZE], iv[FSCRYPT_SLOT_GCM_IV_SIZE],
                tag[FSCRYPT_SLOT_GCM_TAG_SIZE], derived[512 / 8] = {};
        _cleanup_free_ void *encrypted = NULL;
        const EVP_CIPHER *cc;
        size_t encrypted_size;
        ssize_t ss;

        assert(root_fd >= 0);
        assert(iovec_is_set(volume_key));
        assert(password);

        r = dlopen_libcrypto(LOG_ERR);
        if (r < 0)
                return r;

        r = crypto_random_bytes(salt, sizeof(salt));
        if (r < 0)
                return log_error_errno(r, "Failed to generate salt: %m");

        r = crypto_random_bytes(iv, sizeof(iv));
        if (r < 0)
                return log_error_errno(r, "Failed to generate IV: %m");

        CLEANUP_ERASE(derived);

        if (sym_PKCS5_PBKDF2_HMAC(
                            password, strlen(password),
                            salt, sizeof(salt),
                            (int) FSCRYPT_SLOT_PBKDF2_ITERATIONS, sym_EVP_sha512(),
                            sizeof(derived), derived) != 1)
                return log_error_errno(SYNTHETIC_ERRNO(ENOTRECOVERABLE), "PBKDF2 failed");

        context = sym_EVP_CIPHER_CTX_new();
        if (!context)
                return log_oom();

        /* AES-256-GCM: authenticated encryption with explicit random IV */
        assert_se(cc = sym_EVP_aes_256_gcm());

        /* We only use the first 256 bit of the derived key */
        assert(sizeof(derived) >= (size_t) sym_EVP_CIPHER_get_key_length(cc));

        if (sym_EVP_EncryptInit_ex(context, cc, /* impl= */ NULL, /* key= */ NULL, /* iv= */ NULL) != 1)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Failed to initialize encryption context.");

        if (sym_EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_GCM_SET_IVLEN, (int) sizeof(iv), /* ptr= */ NULL) != 1)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Failed to set GCM IV length.");

        if (sym_EVP_EncryptInit_ex(context, /* type= */ NULL, /* impl= */ NULL, derived, iv) != 1)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Failed to set encryption key/IV.");

        if (!ADD_SAFE(&encrypted_size, volume_key->iov_len, (size_t) sym_EVP_CIPHER_get_block_size(cc)))
                return log_error_errno(SYNTHETIC_ERRNO(EOVERFLOW), "Encrypted buffer size would overflow.");

        encrypted = malloc(encrypted_size);
        if (!encrypted)
                return log_oom();

        if (sym_EVP_EncryptUpdate(context, (uint8_t*) encrypted, &encrypted_size_out1, volume_key->iov_base, volume_key->iov_len) != 1)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Failed to encrypt volume key.");

        assert((size_t) encrypted_size_out1 <= encrypted_size);

        if (sym_EVP_EncryptFinal_ex(context, (uint8_t*) encrypted + encrypted_size_out1, &encrypted_size_out2) != 1)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Failed to finish encryption of volume key.");

        assert((size_t) encrypted_size_out1 + (size_t) encrypted_size_out2 <= encrypted_size);
        encrypted_size = (size_t) encrypted_size_out1 + (size_t) encrypted_size_out2;

        if (sym_EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_GCM_GET_TAG, (int) sizeof(tag), tag) != 1)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Failed to retrieve GCM tag.");

        ss = base64mem(salt, sizeof(salt), &salt_base64);
        if (ss < 0)
                return log_oom();

        ss = base64mem(iv, sizeof(iv), &iv_base64);
        if (ss < 0)
                return log_oom();

        ss = base64mem(encrypted, encrypted_size, &encrypted_base64);
        if (ss < 0)
                return log_oom();

        ss = base64mem(tag, sizeof(tag), &tag_base64);
        if (ss < 0)
                return log_oom();

        if (asprintf(&joined, "$v2:%" PRIu32 ":%s:%s:%s:%s",
                     FSCRYPT_SLOT_PBKDF2_ITERATIONS,
                     salt_base64, iv_base64, encrypted_base64, tag_base64) < 0)
                return log_oom();

        xsprintf(label, "trusted.fscrypt_slot%" PRIu32, nr);
        if (fsetxattr(root_fd, label, joined, strlen(joined), 0) < 0)
                return log_error_errno(errno, "Failed to write xattr %s: %m", label);

        log_info("Written key slot %s.", label);

        return 0;
}

void compute_fscrypt_key_descriptor_v1(
                const struct iovec *key,
                uint8_t ret_descriptor[static FSCRYPT_KEY_DESCRIPTOR_SIZE]) {

        uint8_t hashed[512 / 8] = {}, hashed2[512 / 8] = {};

        assert(iovec_is_set(key));
        assert(ret_descriptor);

        CLEANUP_ERASE(hashed);
        CLEANUP_ERASE(hashed2);

        /* v1 descriptor: first 8 bytes of SHA-512(SHA-512(key)). Matches the e4crypt-style derivation. */

        assert_se(sym_SHA512(key->iov_base, key->iov_len, hashed) == hashed);
        assert_se(sym_SHA512(hashed, sizeof(hashed), hashed2) == hashed2);

        assert_cc(sizeof(hashed2) >= FSCRYPT_KEY_DESCRIPTOR_SIZE);

        memcpy(ret_descriptor, hashed2, FSCRYPT_KEY_DESCRIPTOR_SIZE);
}

/* Returns >0 if 'key' is the master key matching 'spec', 0 if not, <0 on error. */
static int fscrypt_key_spec_matches(
                const struct fscrypt_key_specifier *spec,
                const struct iovec *key) {

        int r;

        assert(spec);
        assert(iovec_is_set(key));

        switch (spec->type) {

        case FSCRYPT_KEY_SPEC_TYPE_DESCRIPTOR: {
                uint8_t descriptor[FSCRYPT_KEY_DESCRIPTOR_SIZE];

                compute_fscrypt_key_descriptor_v1(key, descriptor);
                return memcmp(descriptor, spec->u.descriptor, FSCRYPT_KEY_DESCRIPTOR_SIZE) == 0;
        }

        case FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER: {
                uint8_t identifier[FSCRYPT_KEY_IDENTIFIER_SIZE];

                r = compute_fscrypt_key_identifier_v2(key, identifier);
                if (r < 0)
                        return r;

                return memcmp(identifier, spec->u.identifier, FSCRYPT_KEY_IDENTIFIER_SIZE) == 0;
        }

        default:
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL),
                                       "Unexpected fscrypt key specifier type %u.", spec->type);
        }
}

static int fscrypt_slot_try_v1(
                const char *password,
                const void *salt, size_t salt_size,
                const void *encrypted, size_t encrypted_size,
                const struct fscrypt_key_specifier *match,
                struct iovec *ret_decrypted) {

        _cleanup_(EVP_CIPHER_CTX_freep) EVP_CIPHER_CTX *context = NULL;
        _cleanup_(erase_and_freep) void *decrypted = NULL;
        int decrypted_size_out1, decrypted_size_out2;
        uint8_t derived[512 / 8] = {};
        size_t decrypted_size;
        const EVP_CIPHER *cc;
        int r;

        assert(password);
        assert(salt);
        assert(salt_size > 0);
        assert(encrypted);
        assert(encrypted_size > 0);
        assert(match);

        r = dlopen_libcrypto(LOG_ERR);
        if (r < 0)
                return r;

        /* Our construction is like this:
         *
         *   1. In each key slot we store a salt value plus the encrypted volume key
         *
         *   2. Unlocking is via calculating PBKDF2-HMAC-SHA512 of the supplied password (in combination with
         *      the salt), then using the first 256 bit of the hash as key for decrypting the encrypted
         *      volume key in AES256 counter mode.
         *
         *   3. Writing a password is similar: calculate PBKDF2-HMAC-SHA512 of the supplied password (in
         *      combination with the salt), then encrypt the volume key in AES256 counter mode with the
         *      resulting hash.
         */

        CLEANUP_ERASE(derived);

        if (sym_PKCS5_PBKDF2_HMAC(
                            password, strlen(password),
                            salt, salt_size,
                            0xFFFF, sym_EVP_sha512(),
                            sizeof(derived), derived) != 1)
                return log_error_errno(SYNTHETIC_ERRNO(ENOTRECOVERABLE), "PBKDF2 failed.");

        context = sym_EVP_CIPHER_CTX_new();
        if (!context)
                return log_oom();

        /* We use AES256 in counter mode */
        assert_se(cc = sym_EVP_aes_256_ctr());

        /* We only use the first half of the derived key */
        assert(sizeof(derived) >= (size_t) sym_EVP_CIPHER_get_key_length(cc));

        if (sym_EVP_DecryptInit_ex(context, cc, NULL, derived, NULL) != 1)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Failed to initialize decryption context.");

        decrypted_size = encrypted_size + sym_EVP_CIPHER_get_key_length(cc) * 2;
        decrypted = malloc(decrypted_size);
        if (!decrypted)
                return log_oom();

        if (sym_EVP_DecryptUpdate(context, (uint8_t*) decrypted, &decrypted_size_out1, encrypted, encrypted_size) != 1)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Failed to decrypt volume key.");

        assert((size_t) decrypted_size_out1 <= decrypted_size);

        if (sym_EVP_DecryptFinal_ex(context, (uint8_t*) decrypted + decrypted_size_out1, &decrypted_size_out2) != 1)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Failed to finish decryption of volume key.");

        assert((size_t) decrypted_size_out1 + (size_t) decrypted_size_out2 < decrypted_size);
        decrypted_size = (size_t) decrypted_size_out1 + (size_t) decrypted_size_out2;

        r = fscrypt_key_spec_matches(match, &IOVEC_MAKE(decrypted, decrypted_size));
        if (r < 0)
                return r;
        if (r == 0)
                return -ENOANO; /* don't log here */

        if (ret_decrypted) {
                ret_decrypted->iov_base = TAKE_PTR(decrypted);
                ret_decrypted->iov_len = decrypted_size;
        }

        return 0;
}

static int fscrypt_slot_try_v2(
                const char *password,
                uint32_t iterations,
                const struct iovec *salt,
                const struct iovec *iv,
                const struct iovec *encrypted,
                const struct iovec *tag,
                const struct fscrypt_key_specifier *match,
                struct iovec *ret_decrypted) {

        _cleanup_(EVP_CIPHER_CTX_freep) EVP_CIPHER_CTX *context = NULL;
        _cleanup_(erase_and_freep) void *decrypted = NULL;
        int decrypted_size_out1 = 0, decrypted_size_out2 = 0;
        uint8_t derived[512 / 8] = {};
        size_t decrypted_size;
        const EVP_CIPHER *cc;
        int r;

        assert(password);
        assert(iterations > 0);
        assert(iovec_is_set(salt));
        assert(iovec_is_set(iv));
        assert(iovec_is_set(encrypted));
        assert(iovec_is_set(tag));
        assert(match);

        r = dlopen_libcrypto(LOG_ERR);
        if (r < 0)
                return r;

        CLEANUP_ERASE(derived);

        if (sym_PKCS5_PBKDF2_HMAC(
                            password, strlen(password),
                            salt->iov_base, salt->iov_len,
                            (int) iterations, sym_EVP_sha512(),
                            sizeof(derived), derived) != 1)
                return log_error_errno(SYNTHETIC_ERRNO(ENOTRECOVERABLE), "PBKDF2 failed.");

        context = sym_EVP_CIPHER_CTX_new();
        if (!context)
                return log_oom();

        assert_se(cc = sym_EVP_aes_256_gcm());

        /* We only use the first 256 bit of the derived key */
        assert(sizeof(derived) >= (size_t) sym_EVP_CIPHER_get_key_length(cc));

        if (sym_EVP_DecryptInit_ex(context, cc, /* impl= */ NULL, /* key= */ NULL, /* iv= */ NULL) != 1)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Failed to initialize decryption context.");

        if (sym_EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_GCM_SET_IVLEN, (int) iv->iov_len, /* ptr= */ NULL) != 1)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Failed to set GCM IV length.");

        if (sym_EVP_DecryptInit_ex(context, /* type= */ NULL, /* impl= */ NULL, derived, iv->iov_base) != 1)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Failed to set decryption key/IV.");

        if (__builtin_add_overflow(encrypted->iov_len, (size_t) sym_EVP_CIPHER_get_block_size(cc), &decrypted_size))
                return log_error_errno(SYNTHETIC_ERRNO(EOVERFLOW), "Decrypted buffer size would overflow.");

        decrypted = malloc(decrypted_size);
        if (!decrypted)
                return log_oom();

        if (sym_EVP_DecryptUpdate(context, (uint8_t*) decrypted, &decrypted_size_out1, encrypted->iov_base, encrypted->iov_len) != 1)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Failed to decrypt volume key.");

        assert((size_t) decrypted_size_out1 <= decrypted_size);

        /* Set the expected GCM tag before finalisation, as an authentication failure here means the wrong
         * password (or a tampered slot). */
        if (sym_EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_GCM_SET_TAG, (int) tag->iov_len, tag->iov_base) != 1)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Failed to set GCM tag.");

        if (sym_EVP_DecryptFinal_ex(context, (uint8_t*) decrypted + decrypted_size_out1, &decrypted_size_out2) != 1)
                return -ENOANO; /* GCM authentication failed: wrong password or tampered slot */

        assert((size_t) decrypted_size_out1 + (size_t) decrypted_size_out2 <= decrypted_size);
        decrypted_size = (size_t) decrypted_size_out1 + (size_t) decrypted_size_out2;

        r = fscrypt_key_spec_matches(match, &IOVEC_MAKE(decrypted, decrypted_size));
        if (r < 0)
                return r;
        if (r == 0)
                /* Authenticated decryption succeeded but the resulting volume key does not match the policy
                 * descriptor/identifier. Treat as a non-match (e.g. leftover slot from a different fscrypt
                 * setup). */
                return -ENOANO;

        if (ret_decrypted) {
                ret_decrypted->iov_base = TAKE_PTR(decrypted);
                ret_decrypted->iov_len = decrypted_size;
        }

        return 0;
}

int fscrypt_slot_try_one(
                const char *password,
                const char *xattr_value, size_t xattr_size,
                const struct fscrypt_key_specifier *match,
                struct iovec *ret_decrypted) {

        _cleanup_free_ void *salt = NULL, *iv = NULL, *encrypted = NULL, *tag = NULL;
        size_t salt_size, iv_size, encrypted_size, tag_size;
        const char *p, *e;
        const void *body;
        int r;

        assert(password);
        assert(xattr_value);
        assert(xattr_size > 0);
        assert(match);

        body = memory_startswith(xattr_value, xattr_size, "$v2:");
        if (!body) {
                /* Legacy v1 format: "<salt_b64>:<ciphertext_b64>" */
                log_debug("fscrypt slot uses legacy v1 format, will upgrade to v2 on next password change.");

                e = memchr(xattr_value, ':', xattr_size);
                if (!e)
                        return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Malformed legacy fscrypt slot (no separator).");

                r = unbase64mem_full(xattr_value, e - xattr_value, /* secure= */ false, &salt, &salt_size);
                if (r < 0)
                        return log_error_errno(r, "Failed to decode legacy salt: %m");

                r = unbase64mem_full(e + 1, xattr_size - (e - xattr_value) - 1, /* secure= */ false, &encrypted, &encrypted_size);
                if (r < 0)
                        return log_error_errno(r, "Failed to decode legacy ciphertext: %m");

                return fscrypt_slot_try_v1(password,
                                           salt, salt_size,
                                           encrypted, encrypted_size,
                                           match,
                                           ret_decrypted);
        }

        /* v2 format: "$v2:<iterations>:<salt_b64>:<iv_b64>:<ct_b64>:<tag_b64>". Reject if it has NULs. */
        _cleanup_free_ char *body_str = NULL;
        r = make_cstring(body, xattr_size - STRLEN("$v2:"), MAKE_CSTRING_REFUSE_TRAILING_NUL, &body_str);
        if (r < 0)
                return log_error_errno(r, "Malformed v2 fscrypt slot: %m");

        _cleanup_free_ char *iter_str = NULL, *salt_b64 = NULL, *iv_b64 = NULL,
                            *encrypted_b64 = NULL, *tag_b64 = NULL;
        uint32_t iterations;

        p = body_str;
        r = extract_many_words(&p, ":", EXTRACT_DONT_COALESCE_SEPARATORS | EXTRACT_RETAIN_ESCAPE,
                               &iter_str, &salt_b64, &iv_b64, &encrypted_b64, &tag_b64);
        if (r < 0)
                return log_error_errno(r, "Failed to parse v2 fscrypt slot: %m");
        if (r < 5)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Malformed v2 fscrypt slot.");

        if (safe_atou32(iter_str, &iterations) < 0 || iterations == 0 || iterations > INT_MAX)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Invalid iteration count in v2 fscrypt slot.");

        r = unbase64mem(salt_b64, &salt, &salt_size);
        if (r < 0)
                return log_error_errno(r, "Failed to decode v2 salt: %m");
        if (salt_size == 0)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Invalid v2 salt size.");

        r = unbase64mem(iv_b64, &iv, &iv_size);
        if (r < 0)
                return log_error_errno(r, "Failed to decode v2 IV: %m");
        if (iv_size != FSCRYPT_SLOT_GCM_IV_SIZE)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Invalid v2 IV size.");

        r = unbase64mem(encrypted_b64, &encrypted, &encrypted_size);
        if (r < 0)
                return log_error_errno(r, "Failed to decode v2 ciphertext: %m");
        if (encrypted_size == 0)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Empty v2 ciphertext.");

        r = unbase64mem(tag_b64, &tag, &tag_size);
        if (r < 0)
                return log_error_errno(r, "Failed to decode v2 tag: %m");
        if (tag_size != FSCRYPT_SLOT_GCM_TAG_SIZE)
                return log_error_errno(SYNTHETIC_ERRNO(EINVAL), "Invalid v2 tag size.");

        _cleanup_(iovec_done_erase) struct iovec decrypted = {};
        r = fscrypt_slot_try_v2(password,
                                iterations,
                                &IOVEC_MAKE(salt, salt_size),
                                &IOVEC_MAKE(iv, iv_size),
                                &IOVEC_MAKE(encrypted, encrypted_size),
                                &IOVEC_MAKE(tag, tag_size),
                                match,
                                &decrypted);
        if (r < 0)
                return r;

        if (ret_decrypted)
                *ret_decrypted = TAKE_STRUCT(decrypted);

        return 0;
}
