/*
 * xts.h: where the kernel keeps the two key schedules of an XTS key.
 *
 * With aes-xts the volume key is the data key and then the tweak key. A driver of the kernel
 * expands both into one structure, so the two schedules lie at a fixed distance, and a search
 * of memory that finds two schedules at that distance has a pair to try before any other. The
 * distance only says which pairs are tried. Whether a pair is a volume key is decided by the
 * digest of a header.
 */
#ifndef KEEP_XTS_H
#define KEEP_XTS_H

#include "keyscan.h"

#include <stddef.h>
#include <stdint.h>

/* For each structure, the address of the data schedule minus that of the tweak schedule. */
extern const int xts_distances[];
extern const size_t xts_ndistances;

/* The hit that is the data schedule of the tweak schedule TWEAK by the distance WHICH, or -1. */
int xts_data(const struct keyscan_hit *hits, int n, int tweak, size_t which);

#endif
