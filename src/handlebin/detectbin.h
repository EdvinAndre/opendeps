#ifndef DETECT_BIN_H
#define DETECT_BIN_H

#include <stdbool.h>
#include <stdio.h>

typedef enum {
    BIN_UNKNOWN,
    BIN_ELF32,
    BIN_ELF64,
    BIN_MAC32,
    BIN_MAC64,
    BIN_PE32,
    BIN_PE64
} Bin_Type;

/**
 * Determine the type of a binary file.
 * @param filename Path to the file
 * @return Bin_Type enum
 */
Bin_Type detect_executable(const char *filename);


#endif  /* DETECT_BIN_H */