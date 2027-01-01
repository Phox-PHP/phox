/* MD5 and SHA-256 for curl, which otherwise takes them from a TLS library. The names are those
 * of Nettle, one of the libraries that curl knows. */
#ifndef PHOX_HASH_H
#define PHOX_HASH_H

#include <stddef.h>
#include <stdint.h>

#define NETTLE_VERSION_MAJOR 4

struct phox_hash {
  uint32_t state[8];
  uint64_t length;
  uint8_t block[64];
};
#define md5_ctx phox_hash
#define sha256_ctx phox_hash

void md5_init(struct phox_hash *h);
void md5_update(struct phox_hash *h, size_t length, const uint8_t *data);
void md5_digest(struct phox_hash *h, uint8_t *digest);
void sha256_init(struct phox_hash *h);
void sha256_update(struct phox_hash *h, size_t length, const uint8_t *data);
void sha256_digest(struct phox_hash *h, uint8_t *digest);

#endif
