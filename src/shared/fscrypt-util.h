/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include <linux/fscrypt.h>

#include "forward.h"

void compute_fscrypt_key_descriptor_v1(
                const struct iovec *key,
                uint8_t ret_descriptor[static FSCRYPT_KEY_DESCRIPTOR_SIZE]);

int fscrypt_create_policy_v2(
                int dir_fd,
                const struct iovec *volume_key,
                struct fscrypt_key_specifier *ret_spec);

int compute_fscrypt_key_identifier_v2(
                const struct iovec *key,
                uint8_t ret_identifier[static FSCRYPT_KEY_IDENTIFIER_SIZE]);

int fscrypt_v2_ioctl_add(
                int dir_fd,
                const uint8_t *expected_identifier,
                const struct iovec *volume_key);

int fscrypt_v2_ioctl_remove(
                int dir_fd,
                const uint8_t identifier[static FSCRYPT_KEY_IDENTIFIER_SIZE]);

int fscrypt_policy_get(int dir_fd, struct fscrypt_key_specifier *ret_spec);

int fscrypt_slot_set(
                int root_fd,
                const struct iovec *volume_key,
                const char *password,
                uint32_t nr);

/* Returns -ENOANO if the password or decrypted key does not match the slot's policy. */
int fscrypt_slot_try_one(
                const char *password,
                const char *xattr_value, size_t xattr_size,
                const struct fscrypt_key_specifier *match,
                struct iovec *ret_decrypted);
