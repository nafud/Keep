/*
 * xts.c: where the kernel keeps the two key schedules of an XTS key.
 *
 * A schedule is the member key_enc of a struct crypto_aes_ctx, which has 484 bytes: key_enc
 * and key_dec, 240 bytes each, and the length of the key. Read in Linux 4.18, 5.3, 5.4, 5.10,
 * 6.12, 6.18, 7.0 and 7.3, where the offsets are the same unless said otherwise:
 *
 *   x86-64, arch/x86/crypto/aesni-intel_glue.c, the drivers xts-aes-aesni and xts-aes-vaes-*:
 *     struct aesni_xts_ctx is the context of the tweak key and then that of the data key, each
 *     aligned to 16 bytes. The data schedule lies 496 bytes behind the tweak schedule.
 *
 *   arm64, arch/arm64/crypto/aes-glue.c, the drivers xts-aes-ce and xts-aes-neon:
 *     struct crypto_aes_xts_ctx is key1, which xts_set_key expands from the first half of the
 *     key, the data key, and key2 for the tweak key, aligned to 8 bytes. The data schedule
 *     lies 488 bytes before the tweak schedule.
 *
 *   arm64, arch/arm64/crypto/aes-neonbs-glue.c, the driver xts-aes-neonbs, from Linux 5.4 on:
 *     struct aesbs_xts_ctx is the data key in the form of the bit-sliced code, 1712 bytes,
 *     then twkey, the schedule of the tweak key, 240 bytes, then cts, a struct crypto_aes_ctx
 *     of the data key for the last blocks of a request. The data schedule lies 240 bytes
 *     behind the tweak schedule. Before 5.4 the structure has no cts, so it holds the data key
 *     in the bit-sliced form alone, which is no schedule, and there is no pair to find.
 *
 * The table is the same on every machine: a dump of one architecture is searched on another.
 */
#include "xts.h"

const int xts_distances[] = {
    496,        /* struct aesni_xts_ctx */
    -488,       /* struct crypto_aes_xts_ctx */
    240,        /* struct aesbs_xts_ctx */
};
const size_t xts_ndistances = sizeof xts_distances / sizeof xts_distances[0];

int xts_data(const struct keyscan_hit *hits, int n, int tweak, size_t which)
{
    int distance = xts_distances[which], j;
    uint64_t at = hits[tweak].phys;

    if (distance < 0) {
        if (at < (uint64_t)-distance)
            return -1;
        at -= (uint64_t)-distance;
    } else {
        if (at > UINT64_MAX - (uint64_t)distance)
            return -1;
        at += (uint64_t)distance;
    }
    for (j = 0; j < n; j++)
        if (hits[j].nk == hits[tweak].nk && hits[j].phys == at)
            return j;
    return -1;
}
