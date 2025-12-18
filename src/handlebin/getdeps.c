/*
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#define BUF_SIZE 64


#define ELF_MAGIC_BYTES ((unsigned char[]){0x7F, 'E', 'L', 'F'})
#define ELF_MAGIC_SIZE 4

#define MZ_MAGIC_BYTES ((unsigned char[]){'M', 'Z'})
#define MZ_MAGIC_SIZE 2

#define MACOS32_MAGIC 0xFEEDFACE
#define MACOS32_CIGAM 0xCEFAEDFE
#define MACOS64_MAGIC 0xFEEDFACF
#define MACOS64_CIGAM 0xCFFAEDFE

typedef enum {
    BIN_UNKNOWN,
    BIN_ELF32,
    BIN_ELF64,
    BIN_PE,
    BIN_MACOS32,
    BIN_MACOS64
} BinType;

BinType detect_binary(const char *filename) 
{
    FILE *fp = fopen(filename, "rb");
    if (!fp) 
    {
        perror("fopen");
        return BIN_UNKNOWN;
    }

    unsigned char buf[BUF_SIZE];
    if (fread(buf, 1, BUF_SIZE, fp) < 4) {
        fclose(fp);
        return BIN_UNKNOWN;
    }

    if (!memcmp(buf, ELF_MAGIC_BYTES, ELF_MAGIC_SIZE)) 
    {
        fclose(fp);
        if (buf[4] == 1)
            return BIN_ELF32;
        else if (buf[4] == 2)
            return BIN_ELF64;
        else
            return BIN_UNKNOWN;
    }

    uint32_t magic *(uint32_t*)buf;
    if (magic == MACOS32_MAGIC || magic ==  MACOS32_CIGAM) {
        fclose(fp);
        return BIN_MACOS32;
    } else if (magic == MACOS64_MAGIC || magic == MACOS64_CIGAM) {
        fclose(fp);
        return BIN_MACOS64;
    }

    if (!memcmp(buf, MZ_MAGIC_BYTES, MZ_MAGIC_SIZE)) {
        fseek(fp , 0x3C, SEEK_SET);
        uint32_t pe_offset;
        if (fread(&pe_offset, sizeof(pe_offset), 1, fp) == 1) {
            fseek(fp, pe_offset, SEEK_SET);
            unsigned char pe_sig[4];
            if (fread(pe_sig, 1, 4, fp) == 4) {
                unsigned char PE_MAGIC[4] = {'P','E',0,0};
                if (memcmp(pe_sig, PE_MAGIC, 4) == 0) {
                    fclose(fp);
                    return BIN_PE;
                }
            }
        }
    }
    
    fclose(fp);
    return BIN_UNKNOWN;

}*/

#include "common.h"
#include <stdio.h>


static void verify_executable(const char *filename) 
{
    FILE *fp = fopen(filename, "rb");
    if (!fp) {
        perror("fopen");
    }

    unsigned char exe_identity[16];
    fread(exe_identity, 1, 16, fp);
    fclose(fp);

    if (!memcmp(exe_identity, EXE_MAGIC_BYTES, EXE_MAGIC_SIZE)) {
        printf("Maybe an executable (ELF)");
    }
}

#define SHT_DYNAMIC 6
#define DT_NEEDED 1
#define DT_RPATH 15
#define DT_RUNPATH 29
#define DT_SONAME 14

// Currently only works for 64-bit Linux ELF's
static int get_dependancies(const char *filename) 
{
    FILE *fp = fopen(filename, "rb");
    if (!fp) {
        perror("fopen");
        return 1;
    }

    // Read Executable Header (ELF)
    Elf64_Header ehdr;   // Alt name (ehdr)
    fread(&ehdr, sizeof(ehdr), 1, fp);

    // Read Section Headers
    Elf64_Section *section_headers = malloc(ehdr.e_shentsize * ehdr.e_shnum);
    fseek(fp, ehdr.e_shoff, SEEK_SET);
    fread(section_headers, ehdr.e_shentsize, ehdr.e_shnum, fp);

    // Read section string table
    Elf64_Section shstr = section_headers[ehdr.e_shstrndx];
    char *shared_headers = malloc(shstr.sh_size);
    fseek(fp, shstr.sh_offset, SEEK_SET);
    fread(shared_headers, shstr.sh_size, 1, fp);

    // Find .dynamic section
    Elf64_Dynamic dyn_shared;
    int found = 0;
    for (int i = 0; i < ehdr.e_shnum; i++) 
    {
        const char *name = shared_headers + section_headers[i].sh_name;
        if (!strcmp(name, ".dynamic")) 
        {
            dyn_shared = section_headers[i];
            found = 1;
            break;
        }
    }

    if (!found) 
    {
        printf(".dynamic section not found\n");
        free(section_headers);
        free(shared_headers);
        return 1;
    }

    // Read dynamic entries
    int num_entries = dyn_shared.sh_size / sizeof(Elf64_Dynamic);
    Elf64_Dynamic *dyn_entries = malloc(dyn_shared.sh_size);
    fseek(fp, dyn_shared.sh_offset, SEEK_SET);
    fread(dyn_entries, dyn_shared.sh_size, 1, fp);

    // Read dynamic string table
    Elf64_Section str_shdr = section_headers[dyn_shared.sh_link];
    char *dynstr = malloc(str_shdr.sh_size);
    fseek(fp, str_shdr.sh_offset, SEEK_SET);
    fread(dynstr, str_shdr.sh_size, 1, fp);

    // Print relevant dynamic entries
    for (int i = 0; i < num_entries; i++) 
    {
        Elf64_Dynamic dyn = dyn_entries[i];
        switch (dyn.d_tag)
        {
            case DT_NEEDED:
                printf("NEEDED: %s\n", dynstr + dyn.d_un.d_val);
                break;
            case DT_SONAME:
                printf("SONAME: %s\n", dynstr + dyn.d_un.d_val);
                break;
            case DT_RPATH:
                printf("RPATH: %s\n", dynstr + dyn.d_un.d_val);
                break;
            case DT_RUNPATH:
                printf("RUNPATH: %s\n", dynstr + dyn.d_un.d_val);
                break;
        
            default:
                break;
        }
    }

    free(section_headers);
    free(shared_headers);
    free(dyn_entries);
    free(dynstr);
    fclose(fp);
    return 0;


}
