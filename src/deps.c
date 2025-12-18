#include <stdio.h>
#include <string.h>


const char deps_usage_string[] =
        "Usage: deps [-V | --version] [-h | --help] \n"
        "            [-v | --verbose]\n"
        "            <options> [<binary>...]";

static void usage() 
{
    fprintf(stderr, deps_usage_string);
    exit(255);
}

static void handle_options(const char ***argv, int *argc) 
{
    while (*argc > 0) 
    {
        const char *option = (*argv)[0];
        if (option[0] != '-')
            break;

        if (!strcmp(option, "-V") || !strcmp(option, "--version")) {

        } else if (!strcmp(option, "-h") || !strcmp(option, "--help")) {

        } else if (!strcmp(option, "-v") || !strcmp(option, "--verbose")) {

        } else {
            fprintf(stderr, "unknown option: %s\n", option);
            usage();
        }

        (*argv)++;
        (*argc)--;
    }
}

int main(int argc, const char **argv) 
{
    argv++;
    argc--;
    handle_options(&argv, &argc);

    if (!argc) {
        usage();
        exit(1);
    }
    return 1;
}