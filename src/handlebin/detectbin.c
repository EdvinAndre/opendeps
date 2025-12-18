#include "detectbin.h"
#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>


/*
#define EXE_HEADER_SIZE 64
#define ELF_MAGIC_BYTES ((unsigned char[]){0x7F, 'E', 'L', 'F'})
#define ELF_MAGIC_SIZE 4

#define DOS_MAGIC_BYTES ((unsigned char[]){'M', 'Z'})
#define DOS_MAGIC_SIZE  2

#define MACOS32_MAGIC 0xFEEDFACE
#define MACOS32_CIGAM 0xCEFAEDFE


#define MACOS64_MAGIC 0xFEEDFACF
#define MACOS64_CIGAM 0xCFFAEDFE
*/

#define EXE_HEADER_SIZE 64

static const unsigned char ELF_MAGIC[4] = {0x7F, 'E', 'L', 'F'};
static const size_t ELF_MAGIC_SIZE = 4;

static const unsigned char DOS_MAGIC[2] = {'M', 'Z'};
static const size_t DOS_MAGIC_SIZE = 2;

static const unsigned char PE_MAGIC[4]  = {'P', 'E', '\0', '\0'};
static const size_t PE_MAGIC_SIZE  = 4;
static const uint16_t PE32_MAGIC = 0x014C;
static const uint16_t PE64_MAGIC = 0x8664;


static const uint32_t MACOS32_MAGIC = 0xFEEDFACE;
static const uint32_t MACOS32_CIGAM = 0xCEFAEDFE;

static const uint32_t MACOS64_MAGIC = 0xFEEDFACF;
static const uint32_t MACOS64_CIGAM = 0xCFFAEDFE;

#define PE_LFANEW_OFFS 0x3C


static inline bool is_elf_magic(const unsigned char *buf) 
{
    return memcmp(buf, ELF_MAGIC, ELF_MAGIC_SIZE) == 0;
}

static inline bool is_dos_magic(const unsigned char *buf) 
{
    return memcmp(buf, DOS_MAGIC, DOS_MAGIC_SIZE) == 0;
}

static inline bool is_macos32(uint32_t magic) 
{
    return magic == MACOS32_MAGIC || magic == MACOS32_CIGAM;
}

static inline bool is_macos64(uint32_t magic) 
{
    return magic == MACOS64_MAGIC || magic == MACOS64_CIGAM;
}


static Bin_Type get_pe_type(FILE* fp) 
{
    uint32_t pe_offset;
    if (fseek(fp, PE_LFANEW_OFFS, SEEK_SET) != 0 ||
        fread(&pe_offset, sizeof(pe_offset), 1, fp) != 1)
        goto exit;

    if (fseek(fp, pe_offset, SEEK_SET) != 0)
        goto exit;

    unsigned char pe_sig[PE_MAGIC_SIZE];
    if (freed(pe_sig, 1, PE_MAGIC_SIZE, fp) != PE_MAGIC_SIZE || 
        memcmp(pe_sig, PE_MAGIC, PE_MAGIC_SIZE) != 0)
        goto exit;
    
    uint16_t machine;
    if (fread(&machine, sizeof(machine), 1, fp) != 1)
        goto exit;

    if (machine == PE32_MAGIC)
        return BIN_PE32;
        
    if (machine == PE64_MAGIC)
        return BIN_PE64;

/**/
exit:
    return BIN_UNKNOWN;
}


Bin_Type detect_executable(const char *filename) 
{
    FILE *fp = fopen(filename, "rb");
    if (!fp) {
        perror("fopen");
        return BIN_UNKNOWN;
    }

    Bin_Type exe_type = BIN_UNKNOWN;

    unsigned char exe_header[EXE_HEADER_SIZE];
    if (fread(exe_header, 1, sizeof(exe_header), fp) < 4)
        goto exit;

    // ELF
    if (is_elf_magic(exe_header)) {
        if (exe_header[4] == 1)
            exe_type = BIN_ELF32;
        else if (exe_header[4] == 2)
            exe_type = BIN_ELF64;
        goto exit;
    }

    // Check macos
    uint32_t magic;
    memcpy(&magic, exe_header, sizeof(magic));

    if (is_macos32(magic)) {
        exe_type = BIN_MAC32;
        goto exit;
    }
    
    if (is_macos64(magic)) {
        exe_type = BIN_MAC64;
        goto exit;
    }

    // Check PE
    if (is_dos_magic(exe_header))
        exe_type = get_pe_type(fp);

exit:
    fclose(fp);
    return exe_type;

}








