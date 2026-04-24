#include <iostream>
#include <string>
#include <vector>
#include <iomanip>
#include <sstream>

extern "C" {
    /**
     * A simple but fast hashing function (FNV-1a) implemented in C++.
     * Used for message integrity checks in the secure messaging system.
     */
    unsigned long long calculate_integrity_tag(const char* data) {
        if (!data) return 0;
        
        unsigned long long hash = 14695981039346656037ULL;
        while (*data) {
            hash ^= (unsigned char)(*data++);
            hash *= 1099511628211ULL;
        }
        return hash;
    }

    /**
     * A lightweight encryption layer (XTEA) to demonstrate C++ based security.
     * This adds an extra layer of obfuscation before the main RSA/AES encryption.
     */
    void xtea_encrypt(unsigned int num_rounds, uint32_t v[2], uint32_t const k[4]) {
        unsigned int i;
        uint32_t v0 = v[0], v1 = v[1], sum = 0, delta = 0x9E3779B9;
        for (i = 0; i < num_rounds; i++) {
            v0 += (((v1 << 4) ^ (v1 >> 5)) + v1) ^ (sum + k[sum & 3]);
            sum += delta;
            v1 += (((v0 << 4) ^ (v0 >> 5)) + v0) ^ (sum + k[(sum >> 11) & 3]);
        }
        v[0] = v0; v[1] = v1;
    }

    void xtea_decrypt(unsigned int num_rounds, uint32_t v[2], uint32_t const k[4]) {
        unsigned int i;
        uint32_t v0 = v[0], v1 = v[1], delta = 0x9E3779B9, sum = delta * num_rounds;
        for (i = 0; i < num_rounds; i++) {
            v1 -= (((v0 << 4) ^ (v0 >> 5)) + v0) ^ (sum + k[(sum >> 11) & 3]);
            sum -= delta;
            v0 -= (((v1 << 4) ^ (v1 >> 5)) + v1) ^ (sum + k[sum & 3]);
        }
        v[0] = v0; v[1] = v1;
    }

    // Exported function for Python to use XTEA on a buffer
    void process_data_cpp(unsigned char* data, int length, const uint32_t* key, bool encrypt) {
        int num_blocks = length / 8;
        for (int i = 0; i < num_blocks; i++) {
            uint32_t* v = (uint32_t*)(data + (i * 8));
            if (encrypt) {
                xtea_encrypt(32, v, key);
            } else {
                xtea_decrypt(32, v, key);
            }
        }
    }
}
