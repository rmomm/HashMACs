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

struct Chain {
    uint16_t start;
    uint16_t end;
};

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


vector<Chain> generateTable(int K, int L, const string& r) {
    vector<Chain> table;

    static random_device rd;
    static mt19937 gen(rd());

    uniform_int_distribution<int> dist(0, 65535);

    for (int i = 0; i < K; i++) {
        uint16_t start = static_cast<uint16_t>(dist(gen));
        uint16_t end = generateChain(start, L, r);

        table.push_back({ start, end });
    }

    return table;
}

int findChainByEnd(const vector<Chain>& table, uint16_t value) {

    for (int i = 0; i < table.size(); i++) {

        if (table[i].end == value) {
            return i;
        }
    }

    return -1;
}


bool findPreimage(uint16_t targetHash, const vector<Chain>& table, int L, const string& r, string& preimage, int& attempts) {
    uint16_t y = targetHash;

    attempts = 0;
    for (int j = 0; j < L; j++) {

        int foundIndex = findChainByEnd(table, y);
        attempts++;

        if (foundIndex != -1) {
            uint16_t current = table[foundIndex].start;

            for (int m = 0; m < L; m++) {
                uint16_t next = nextValue(current, r);

                attempts++;

                if (next == targetHash) {
                    preimage = generateRedundancy(current, r);
                    return true;
                }

                current = next;
            }
        }
        y = nextValue(y, r);
    }

    return false;
}

string generateRandomMessage256() {
    static random_device rd;
    static mt19937 gen(rd());

    uniform_int_distribution<int> dist(0, 255);

    string message;

    for (int i = 0; i < 32; i++) {
        message += static_cast<char>(dist(gen));
    }

    return message;
}

string toHex(const string& data) {
    string result;
    CryptoPP::StringSource(data, true, new CryptoPP::HexEncoder(new CryptoPP::StringSink(result), false));

    return result;
}



int main() {
    int K = 1024;
    int L = 32;

    string r = generateRandomVector();

    vector<Chain> table = generateTable(K, L, r);

    cout << "Number of chains: " << K << endl;
    cout << "Chain length: " << L << endl;

    string targetMessage = generateRandomMessage256();

    string targetFullHash = getHash(targetMessage);
    string targetShortHash = get16BitHash(targetFullHash);

    uint16_t targetHash = static_cast<uint16_t>(stoul(targetShortHash, nullptr, 16));

    string foundPreimage;
    int attempts = 0;

    cout << endl;
    cout << "Starting Hellman attack..." << endl;

    bool success = findPreimage(targetHash, table, L, r, foundPreimage, attempts);

    cout << endl;
    cout << "========== ATTACK RESULTS ==========" << endl;
    cout << "Original message (hex): " << toHex(targetMessage) << endl;
    cout << "Original full hash: " << targetFullHash << endl;
    cout << "Target 16-bit hash: " << targetShortHash << endl;

    if (success) {

        string foundHash = get16BitHash(getHash(foundPreimage));

        cout << endl;
        cout << "Preimage found!" << endl;
        cout << "Found preimage (hex): " << toHex(foundPreimage) << endl;
        cout << "Found preimage hash: " << foundHash << endl;
        cout << "Attempts: " << attempts << endl;
        cout << "Verification: " << (foundHash == targetShortHash  ? "SUCCESS" : "FAILED") << endl;
    }
    else {
        cout << endl;
        cout << "Preimage not found!" << endl;
        cout << "Attempts: " << attempts << endl;
    }

    return 0;
}
