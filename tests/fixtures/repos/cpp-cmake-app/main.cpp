#include <iostream>
#include <cstring>
#include <openssl/sha.h>
#include <openssl/opensslv.h>
#include <zlib.h>

int main() {
    const char *msg = "Hello World!";
    unsigned char hash[SHA256_DIGEST_LENGTH];

    SHA256(reinterpret_cast<const unsigned char *>(msg), std::strlen(msg), hash);
    std::cout << msg << "\n"
              << "OpenSSL: " << OPENSSL_VERSION_TEXT << "\n"
              << "zlib: " <<zlibVersion() << std::endl;

    return 0;
}