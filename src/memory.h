/*
 * memory.h: the memory image of a run on the running system (see memory.c).
 */
#ifndef KEEP_MEMORY_H
#define KEEP_MEMORY_H

#include "image.h"
#include "run.h"

struct memory_image {                   /* one image that was asked for, and what became of it */
    enum image_format format;
    const char *status;                 /* captured, skipped, failed or interrupted */
    char file[48];                      /* in the folder of the run, empty where none is kept: the file of
                                           an image that was interrupted is the part that was read */
    uint64_t bytes;
    char sha256[65];
    int direct;                         /* written with direct writes, which pass the page cache */
    char note[400];
};

struct memory_result {
    struct memory_image images[IMAGE_FORMATS];
    size_t nimages, captured;
    unsigned seconds;                   /* that the one read of the memory took */
    char system_map[PATH_MAX];          /* the file that memory/System.map is a copy of */
};

/* The tone of the status of an image on the screen. */
enum run_tone memory_tone(const struct memory_image *m);

/* Take the memory of the machine once and write it in each of the N formats into memory/ of
   the folder of the run, with what the lab needs beside it to name the kernel. */
void memory_run(struct run *r, const enum image_format *formats, size_t n, struct memory_result *res);

/* The same for a preflight, which takes no image: the source, and for each of the N formats
   the room that its image takes of the ROOM bytes that the destination has for the images. */
void memory_foresee(struct run *r, const enum image_format *formats, size_t n, uint64_t room);

#endif
