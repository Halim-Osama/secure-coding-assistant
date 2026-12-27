/* Deliberately vulnerable code for testing the scanner. Do not run. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    char name[16];
    char copy[16];
    gets(name);
    strcpy(copy, argv[1]);
    printf(name);
    system(name);
    return rand();
}
