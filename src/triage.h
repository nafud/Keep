/*
 * triage.h: the triage of the running system (see triage.c).
 */
#ifndef KEEP_TRIAGE_H
#define KEEP_TRIAGE_H

#define KEEP_VERSION "2.1 (2026-12)"
#include "image.h"

#include <stddef.h>

struct triage_options {
    const char *dest;           /* the destination directory */
    unsigned budget;            /* proof attempts per key on the memory route */
    enum image_format formats[IMAGE_FORMATS];   /* of the memory images to take after the keys */
    size_t nformats;
    int plain;                  /* -n: no colour on the screen and no line that is written over */
    int preflight;              /* -p: say what a run with these options would meet, and write nothing */
};

/* Returns the exit status: 0 when the run completed and was flushed, 1 when it could not start,
   a write or a flush to the destination failed, or a memory image that was asked for is not
   there. A preflight returns 0 where it could look at every mapped device, and 1 where a run
   could not start or a device could not be looked at. */
int triage_run(const struct triage_options *o);

#endif
