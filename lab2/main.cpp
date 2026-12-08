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

int main() {

    string test = "hello";

    string fullHash = getHash(test);

    cout << "Message: " << test << endl;
    cout << "Full hash: " << fullHash << endl;
    cout << "16-bit hash: " << get16BitHash(fullHash) << endl;
    cout << "32-bit hash: " << get32BitHash(fullHash) << endl;

    return 0;
}
