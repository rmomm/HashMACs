#include <iostream>
#include <string>
#include <fstream>
#include <random>
#include <unordered_map>
#include <vector>
#include <cstdint>
#include <iomanip>

#include <cryptopp/ripemd.h>
#include <cryptopp/hex.h>
#include <cryptopp/filters.h>

using namespace std;

string getHash(const string& msg) {
    CryptoPP::RIPEMD320 hash;
    string result;

    CryptoPP::StringSource(msg, true,
        new CryptoPP::HashFilter(hash,
            new CryptoPP::HexEncoder(
                new CryptoPP::StringSink(result), false)));

    return result;
}


string get16BitHash(const string& hash) {
    return hash.substr(hash.size() - 4);
}

string get32BitHash(const string& hash) {
    return hash.substr(hash.size() - 8);
}

string generateRandomVector() {
    static random_device rd;
    static mt19937 gen(rd());

    uniform_int_distribution<int> dist(0, 255);

    string r;

    for (int i = 0; i < 14; i++) {
        r += static_cast<char>(dist(gen));
    }

    return r;
}

string generateRedundancy(uint16_t x, const string& r) {

    string result = r;

    result += static_cast<char>((x >> 8) & 0xFF);
    result += static_cast<char>(x & 0xFF);

    return result;
}

uint16_t nextValue(uint16_t x, const string& r) {

    string message = generateRedundancy(x, r);
    string fullHash = getHash(message);
    string shortHash = get16BitHash(fullHash);

    return static_cast<uint16_t>(stoul(shortHash, nullptr, 16));
}

uint16_t generateChain(uint16_t start, int L, const string& r) {

    uint16_t current = start;

    for (int i = 0; i < L; i++) {
        current = nextValue(current, r);
    }

    return current;
}


int main() {

    string test = "hello";

    string fullHash = getHash(test);

    cout << "Message: " << test << endl;
    cout << "Full hash: " << fullHash << endl;
    cout << "16-bit hash: " << get16BitHash(fullHash) << endl;
    cout << "32-bit hash: " << get32BitHash(fullHash) << endl;

    string r = generateRandomVector();

    uint16_t x = 12345;

    string redundancy = generateRedundancy(x, r);

    cout << endl;
    cout << "Redundancy length: " << redundancy.size() << " bytes" << endl;
    cout << "Redundancy length: " << redundancy.size() * 8 << " bits" << endl;

    uint16_t x0 = 12345;

    uint16_t x1 = nextValue(x0, r);
    uint16_t x2 = nextValue(x1, r);

    cout << endl;
    cout << "Initial value: " << x0 << endl;
    cout << "Next value: " << x1 << endl;
    cout << "Next value: " << x2 << endl;


    int L = 5;

    uint16_t start = 12345;
    uint16_t end = generateChain(start, L, r);

    cout << endl;
    cout << "Chain length: " << L << endl;
    cout << "Chain start: " << start << endl;
    cout << "Chain end: " << end << endl;

    return 0;


}
