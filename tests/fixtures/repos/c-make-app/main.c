#include <stdio.h>
#include <string.h>
#include <openssl/sha.h>
#include <openssl/opensslv.h>
#include <zlib.h>
#include <libxml/xmlversion.h>

int main(void) {
    const char *msg = "Hello World!";
    unsigned char hash[SHA256_DIGEST_LENGTH];

    SHA256((const unsigned char *)msg, strlen(msg), hash);
    printf("%s\n", msg);
    printf("OpenSSL: %s\n", OPENSSL_VERSION_TEXT);
    printf("zlib: %s\n", zlibVersion());
    printf("libxm12: %s\n", LIBXML_DOTTED_VERSION);
    return 0;
}