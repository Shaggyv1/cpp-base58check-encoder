#include <iostream>
#include <string>
#include <vector>
#include <algorithm>
#include <cstring>
#include <iomanip>
#include <sstream>

// --- Compact SHA-256 Hashing Implementation ---
class SHA256 {
public:
    SHA256() { reset(); }

    void reset() {
        h[0] = 0x6a09e667; h[1] = 0xbb67ae85; h[2] = 0x3c6ef372; h[3] = 0xa54ff53a;
        h[4] = 0x510e527f; h[5] = 0x9b05688c; h[6] = 0x1f83d9ab; h[7] = 0x5be0cd19;
        length = 0;
        buffer_len = 0;
    }

    void update(const uint8_t* data, size_t len) {
        for (size_t i = 0; i < len; ++i) {
            buffer[buffer_len++] = data[i];
            length += 8;
            if (buffer_len == 64) {
                transform();
                buffer_len = 0;
            }
        }
    }

    void finalize(uint8_t hash[32]) {
        uint64_t total_bits = length;
        // Append pad byte 0x80
        uint8_t pad = 0x80;
        update(&pad, 1);
        
        // Pad with zeros until block is 56 bytes filled (leaving 8 bytes for length)
        uint8_t zero = 0x00;
        while (buffer_len != 56) {
            update(&zero, 1);
        }
        
        // Append original length in bits (big-endian 64-bit value)
        for (int i = 7; i >= 0; --i) {
            uint8_t len_byte = (total_bits >> (i * 8)) & 0xff;
            update(&len_byte, 1);
        }
        
        // Format final hash into output array
        for (int i = 0; i < 8; ++i) {
            hash[i * 4]     = (h[i] >> 24) & 0xff;
            hash[i * 4 + 1] = (h[i] >> 16) & 0xff;
            hash[i * 4 + 2] = (h[i] >> 8)  & 0xff;
            hash[i * 4 + 3] = h[i]         & 0xff;
        }
    }

    static std::vector<uint8_t> hash_double(const std::vector<uint8_t>& data) {
        std::vector<uint8_t> first(32);
        std::vector<uint8_t> second(32);
        
        SHA256 ctx;
        ctx.update(data.data(), data.size());
        ctx.finalize(first.data());
        
        ctx.reset();
        ctx.update(first.data(), 32);
        ctx.finalize(second.data());
        
        return second;
    }

private:
    uint32_t h[8];
    uint64_t length;
    uint8_t buffer[64];
    size_t buffer_len;

    static inline uint32_t rotr(uint32_t x, uint32_t n) {
        return (x >> n) | (x << (32 - n));
    }

    static inline uint32_t choose(uint32_t x, uint32_t y, uint32_t z) {
        return (x & y) ^ (~x & z);
    }

    static inline uint32_t majority(uint32_t x, uint32_t y, uint32_t z) {
        return (x & y) ^ (x & z) ^ (y & z);
    }

    static inline uint32_t sig0(uint32_t x) { return rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3); }
    static inline uint32_t sig1(uint32_t x) { return rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10); }
    static inline uint32_t sum0(uint32_t x) { return rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22); }
    static inline uint32_t sum1(uint32_t x) { return rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25); }

    void transform() {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (buffer[i * 4] << 24) | (buffer[i * 4 + 1] << 16) | (buffer[i * 4 + 2] << 8) | buffer[i * 4 + 3];
        }
        for (int i = 16; i < 64; ++i) {
            w[i] = sig1(w[i - 2]) + w[i - 7] + sig0(w[i - 15]) + w[i - 16];
        }

        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], h_val = h[7];

        const uint32_t k[64] = {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
        };

        for (int i = 0; i < 64; ++i) {
            uint32_t temp1 = h_val + sum1(e) + choose(e, f, g) + k[i] + w[i];
            uint32_t temp2 = sum0(a) + majority(a, b, c);
            h_val = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }

        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += h_val;
    }
};

// --- Base58 Check Encoding Implementation ---
const char BASE58_ALPHABET[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

// Encodes a byte array to Base58
std::string encode_base58(const std::vector<uint8_t>& bytes) {
    if (bytes.empty()) return "";
    
    // Count leading zeros
    int zero_count = 0;
    while (zero_count < static_cast<int>(bytes.size()) && bytes[zero_count] == 0) {
        zero_count++;
    }
    
    // Estimate output size: log(256)/log(58) ~ 1.38
    std::vector<uint8_t> b58(bytes.size() * 138 / 100 + 1, 0);
    
    for (size_t i = zero_count; i < bytes.size(); ++i) {
        int carry = bytes[i];
        for (int j = static_cast<int>(b58.size()) - 1; j >= 0; --j) {
            int val = b58[j] * 256 + carry;
            b58[j] = val % 58;
            carry = val / 58;
        }
    }
    
    // Find first non-zero output position
    auto it = std::find_if(b58.begin(), b58.end(), [](uint8_t v) { return v != 0; });
    
    std::string result = "";
    // Prepend leading '1' characters for each original leading zero byte
    for (int i = 0; i < zero_count; ++i) {
        result += '1';
    }
    
    // Append mapped base58 chars
    while (it != b58.end()) {
        result += BASE58_ALPHABET[*it];
        it++;
    }
    
    return result;
}

// Decodes a Base58 string back to bytes
std::vector<uint8_t> decode_base58(const std::string& b58_str) {
    std::vector<uint8_t> result;
    if (b58_str.empty()) return result;
    
    // Count leading '1's
    int zero_count = 0;
    while (zero_count < static_cast<int>(b58_str.length()) && b58_str[zero_count] == '1') {
        zero_count++;
    }
    
    // Decode calculation: output buffer estimation
    std::vector<uint8_t> decoded(b58_str.length() * 733 / 1000 + 1, 0);
    
    for (size_t i = zero_count; i < b58_str.length(); ++i) {
        const char* p = std::strchr(BASE58_ALPHABET, b58_str[i]);
        if (!p) {
            throw std::invalid_argument("Invalid Base58 character found");
        }
        int carry = p - BASE58_ALPHABET;
        for (int j = static_cast<int>(decoded.size()) - 1; j >= 0; --j) {
            int val = decoded[j] * 58 + carry;
            decoded[j] = val % 256;
            carry = val / 256;
        }
    }
    
    // Find first non-zero decoded byte
    auto it = std::find_if(decoded.begin(), decoded.end(), [](uint8_t v) { return v != 0; });
    
    // Copy zeros
    result.assign(zero_count, 0);
    while (it != decoded.end()) {
        result.push_back(*it);
        it++;
    }
    
    return result;
}

// Encodes payload using Base58 Check format
std::string encode_base58_check(uint8_t version, const std::vector<uint8_t>& payload) {
    std::vector<uint8_t> data;
    data.push_back(version);
    data.insert(data.end(), payload.begin(), payload.end());
    
    // Double SHA256 of version + payload
    std::vector<uint8_t> checksum = SHA256::hash_double(data);
    
    // Append first 4 bytes of checksum
    data.insert(data.end(), checksum.begin(), checksum.begin() + 4);
    
    return encode_base58(data);
}

// Decodes and validates Base58 Check string
bool decode_base58_check(const std::string& b58_check_str, uint8_t& version, std::vector<uint8_t>& payload) {
    try {
        std::vector<uint8_t> data = decode_base58(b58_check_str);
        if (data.size() < 5) return false; // Must be at least: version(1) + checksum(4)
        
        version = data[0];
        payload.assign(data.begin() + 1, data.end() - 4);
        
        // Extract original checksum
        std::vector<uint8_t> original_checksum(data.end() - 4, data.end());
        
        // Recalculate checksum
        std::vector<uint8_t> check_data(data.begin(), data.end() - 4);
        std::vector<uint8_t> calculated_hash = SHA256::hash_double(check_data);
        
        // Compare checksums
        for (int i = 0; i < 4; ++i) {
            if (original_checksum[i] != calculated_hash[i]) {
                return false; // Checksum mismatch
            }
        }
        return true;
    } catch (...) {
        return false; // Invalid base58 characters or errors
    }
}

// Utility to parse hex string into bytes
std::vector<uint8_t> parse_hex(const std::string& hex) {
    std::vector<uint8_t> bytes;
    for (size_t i = 0; i < hex.length(); i += 2) {
        std::string byteString = hex.substr(i, 2);
        uint8_t byte = static_cast<uint8_t>(std::strtol(byteString.c_str(), nullptr, 16));
        bytes.push_back(byte);
    }
    return bytes;
}

// Utility to output bytes in hex
std::string to_hex(const std::vector<uint8_t>& bytes) {
    std::stringstream ss;
    for (uint8_t b : bytes) {
        ss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(b);
    }
    return ss.str();
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cout << "Base58 Check Cryptographic Encoder / Decoder CLI (C++)" << std::endl;
        std::cout << "\nUsage:" << std::endl;
        std::cout << "  base58 -e <version_hex> <payload_hex>   (Encode Base58Check)" << std::endl;
        std::cout << "  base58 -d <base58_check_string>        (Decode & Validate)" << std::endl;
        std::cout << "\nExample:" << std::endl;
        std::cout << "  base58 -e 00 010966776006953D5567439E5E39F86A0D273BEA" << std::endl;
        return 1;
    }

    std::string mode = argv[1];

    if (mode == "-e") {
        if (argc < 4) {
            std::cerr << "Error: Missing arguments for encoding." << std::endl;
            return 1;
        }
        
        std::string ver_hex = argv[2];
        std::string pay_hex = argv[3];
        
        uint8_t version = static_cast<uint8_t>(std::strtol(ver_hex.c_str(), nullptr, 16));
        std::vector<uint8_t> payload = parse_hex(pay_hex);
        
        std::string encoded = encode_base58_check(version, payload);
        std::cout << "Encoded Base58Check: " << encoded << std::endl;
    } 
    else if (mode == "-d") {
        if (argc < 3) {
            std::cerr << "Error: Missing base58 check string for decoding." << std::endl;
            return 1;
        }
        
        std::string b58_str = argv[2];
        uint8_t version;
        std::vector<uint8_t> payload;
        
        if (decode_base58_check(b58_str, version, payload)) {
            std::cout << "Decoded:   SUCCESS (Checksum Valid)" << std::endl;
            std::cout << "Version:   0x" << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(version) << std::endl;
            std::cout << "Payload:   " << to_hex(payload) << std::endl;
        } else {
            std::cerr << "Decoded:   FAILED (Invalid format or corrupted checksum)" << std::endl;
            return 1;
        }
    } 
    else {
        std::cerr << "Error: Invalid mode. Use -e or -d." << std::endl;
        return 1;
    }

    return 0;
}

// End of Base58 Check encoder and decoder module
