#include <iostream>
#include <string>
#include <vector>
#include <array>
#include <algorithm>
#include <random>
#include <cstdint>
#include <chrono>
#include <iomanip>
#include <fstream>
#include <sstream>
#include <cmath>

#include <cryptopp/ripemd.h>
#include <cryptopp/hex.h>
#include <cryptopp/filters.h>

using namespace std;


const int HASH_BITS = 16;
const int HASH_SPACE = 1 << HASH_BITS;

const int REDUNDANCY_SIZE = 14;
const int MESSAGE_SIZE = REDUNDANCY_SIZE + 2;

const int EXPERIMENTS = 10000;
const int PROGRESS_STEP = 1000;

const bool RUN_PART1 = false;
const bool RUN_PART2 = true;


const int K1_VALUES[] = { 1024, 4096, 16384 };
const int K2_VALUES[] = { 256, 1024, 4096 };
const int L_VALUES[] = { 32, 64, 128 };

using Redundancy = array<unsigned char, REDUNDANCY_SIZE>;
using Message = array<unsigned char, MESSAGE_SIZE>;

struct Chain {
    uint16_t start;
    uint16_t end;
};

struct Table {
    Redundancy r;
    vector<Chain> chains;
};

struct Counters {
    uint64_t hashes = 0;
    uint64_t lookups = 0;
};

struct Example {
    bool exists = false;

    int tables = 0;
    int K = 0;
    int L = 0;

    string originalMessage;
    string targetHash;
    string preimage;

    uint64_t hashes = 0;
    uint64_t lookups = 0;
};

struct Result {
    double success = 0.0;
    double failure = 0.0;
    double theory = 0.0;

    long long buildTimeMs = 0;
    long long attackTimeMs = 0;

    double averageHashes = 0.0;
    double averageLookups = 0.0;
};

mt19937& getGenerator() {
    static random_device rd;
    static mt19937 gen(rd());
    return gen;
}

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

uint16_t hash16(const unsigned char* data, size_t size) {
    static thread_local CryptoPP::RIPEMD320 hash;

    unsigned char digest[CryptoPP::RIPEMD320::DIGESTSIZE];

    hash.CalculateDigest(digest, data, size);

    return static_cast<uint16_t>(
        (static_cast<uint16_t>(
            digest[CryptoPP::RIPEMD320::DIGESTSIZE - 2]) << 8)
        |
        digest[CryptoPP::RIPEMD320::DIGESTSIZE - 1]
        );
}

Redundancy generateRandomVector() {
    uniform_int_distribution<int> dist(0, 255);

    Redundancy r;

    for (auto& b : r) {
        b = static_cast<unsigned char>(dist(getGenerator()));
    }

    return r;
}


Message redundancy(uint16_t x, const Redundancy& r) {
    Message message;

    copy(r.begin(), r.end(), message.begin());

    message[REDUNDANCY_SIZE] = static_cast<unsigned char>((x >> 8) & 0xFF);
    message[REDUNDANCY_SIZE + 1] = static_cast<unsigned char>(x & 0xFF);

    return message;
}

uint16_t nextValue(uint16_t x, const Redundancy& r) {
    Message message = redundancy(x, r);

    return hash16(message.data(), message.size());
}


Table generateTable(int K, int L) {
    Table table;

    table.r = generateRandomVector();
    table.chains.reserve(K);

    uniform_int_distribution<int> dist(0, HASH_SPACE - 1);

    for (int i = 0; i < K; i++) {
        uint16_t start = static_cast<uint16_t>(dist(getGenerator()));

        uint16_t current = start;

        for (int j = 0; j < L; j++) {
            current = nextValue(current, table.r);
        }

        table.chains.push_back({ start, current });
    }

    sort(table.chains.begin(), table.chains.end(), [](const Chain& a, const Chain& b) {
            return a.end < b.end;
        }
    );

    return table;
}

bool findPreimage(uint16_t target, const vector<Table>& tables, int L, Message& preimage, Counters& count) {
    count = {};
    vector<uint16_t> y(tables.size(), target);

    for (int j = 0; j < L; j++) {

        for (size_t t = 0; t < tables.size(); t++) {
            const vector<Chain>& chains = tables[t].chains;
            const Redundancy& r = tables[t].r;

            count.lookups++;

            auto it = lower_bound(chains.begin(), chains.end(), y[t], [](const Chain& chain, uint16_t value) {
                    return chain.end < value;
                }
            );

            for (; it != chains.end() && it->end == y[t]; ++it) {
                uint16_t current = it->start;

                for (int step = 0; step < L - j - 1; step++) {
                    current = nextValue(current, r);
                    count.hashes++;
                }

                count.hashes++;

                if (nextValue(current, r) == target) {
                    preimage = redundancy(current, r);
                    return true;
                }
            }

            if (j + 1 < L) {
                y[t] = nextValue(y[t], r);
                count.hashes++;
            }
        }
    }

    return false;
}

array<unsigned char, 32> generateRandomMessage256() {
    array<unsigned char, 32> message;

    uniform_int_distribution<int> dist(0, 255);

    for (auto& b : message) {
        b = static_cast<unsigned char>(dist(getGenerator()));
    }

    return message;
}

string toHex(const unsigned char* data, size_t size) {
    ostringstream out;

    out << hex << setfill('0');

    for (size_t i = 0; i < size; i++) {
        out << setw(2) << static_cast<int>(data[i]);
    }

    return out.str();
}

string toHex16(uint16_t value) {
    ostringstream out;

    out << hex << setfill('0') << setw(4) << value;

    return out.str();
}

double hellmanProbability(int K, int L) {
    double sum = 0.0;

    for (int i = 1; i <= K; i++) {
        double base =
            1.0 - static_cast<double>(i) * L / HASH_SPACE;

        if (base <= 0.0) {
            break;
        }

        sum += base * (1.0 - pow(base, L)) / (1.0 - base);
    }

    return min(1.0, sum / HASH_SPACE);
}


Result runExperiment(int tablesCount, int K, int L, Example& example, ostream& report) {
    vector<Table> tables;
    tables.reserve(tablesCount);

    cout << "Generating " << tablesCount << " table(s), K = " << K  << ", L = " << L << "\n";
    cout.flush();

    auto buildStart = chrono::steady_clock::now();

    for (int t = 0; t < tablesCount; t++) {
        tables.push_back(generateTable(K, L));
    }

    auto buildEnd = chrono::steady_clock::now();

    long long buildTimeMs = chrono::duration_cast<chrono::milliseconds>(buildEnd - buildStart).count();
    cout << "Tables ready. Build time: " << buildTimeMs << " ms\n";

    int successes = 0;

    uint64_t totalHashes = 0;
    uint64_t totalLookups = 0;

    auto attackStart = chrono::steady_clock::now();

    for (int i = 0; i < EXPERIMENTS; i++) {
        auto message = generateRandomMessage256();

        uint16_t target = hash16(message.data(), message.size());

        Message preimage;
        Counters count;

        bool found = findPreimage(target, tables, L, preimage, count);

        if (found &&
            hash16(preimage.data(), preimage.size()) == target) {
            successes++;

            if (!example.exists) {
                example.exists = true;

                example.tables = tablesCount;
                example.K = K;
                example.L = L;

                example.originalMessage = toHex(message.data(), message.size());

                example.targetHash = toHex16(target);

                example.preimage = toHex(preimage.data(), preimage.size());

                example.hashes = count.hashes;
                example.lookups = count.lookups;
            }
        }

        totalHashes += count.hashes;
        totalLookups += count.lookups;

        if ((i + 1) % PROGRESS_STEP == 0) {
            cout << "Progress: " << (i + 1) << " / " << EXPERIMENTS << " | K = " << K << " | L = " << L << "\n";
            cout.flush();
            report << "Progress: " << (i + 1) << " / " << EXPERIMENTS << " | K = " << K  << " | L = " << L << "\n";

            report.flush();
        }
    }

    auto attackEnd = chrono::steady_clock::now();

    long long attackTimeMs = chrono::duration_cast<chrono::milliseconds>(attackEnd - attackStart).count();

    Result result;

    result.success = 100.0 * successes / EXPERIMENTS;
    result.failure = 100.0 - result.success;

    double singleTableProbability = hellmanProbability(K, L);

    result.theory = 100.0 * (1.0 - pow(1.0 - singleTableProbability, tablesCount));

    result.buildTimeMs = buildTimeMs;
    result.attackTimeMs = attackTimeMs;

    result.averageHashes = static_cast<double>(totalHashes) / EXPERIMENTS;
    result.averageLookups = static_cast<double>(totalLookups) / EXPERIMENTS;

    cout << "\nRESULT: K = " << K << ", L = " << L << "\n";

    cout << "Successful attacks: " << successes << "\n";
    cout << "Failed attacks: " << EXPERIMENTS - successes << "\n";
    cout << fixed << setprecision(2);
    cout << "Success probability: " << result.success << "%\n";
    cout << "Failure probability: " << result.failure << "%\n";
    cout << "Theoretical estimate: " << result.theory << "%\n";
    cout << "Table generation time: " << result.buildTimeMs << " ms\n";
    cout << "Search time: " << result.attackTimeMs << " ms\n";
    cout << "Average hash calculations: " << result.averageHashes << "\n";
    cout << "Average index lookups: " << result.averageLookups << "\n";

    cout << "----------------------------------------\n";

    report << fixed << setprecision(2);

    report << "\nK = " << K << ", L = " << L << ", tables = " << tablesCount << "\n";

    report << "Successful attacks: " << successes << "\n";
    report << "Failed attacks: " << EXPERIMENTS - successes << "\n";
    report << "Success probability: " << result.success << "%\n";
    report << "Failure probability: " << result.failure << "%\n";
    report << "Theoretical estimate: "  << result.theory << "%\n";
    report << "Table generation time: " << result.buildTimeMs << " ms\n";
    report << "Search time: "  << result.attackTimeMs << " ms\n";
    report << "Average hash calculations: " << result.averageHashes << "\n";
    report << "Average index lookups: "  << result.averageLookups << "\n";
    report << "----------------------------------------\n";

    report.flush();

    return result;
}

void printSummaryTable(const string& title, const int KValues[], const int LValues[], double values[3][3], ostream& out) {
    out << "\n" << title << "\n";
    out << left << setw(12) << "K / L";

    for (int j = 0; j < 3; j++) {
        out << setw(12) << LValues[j];
    }

    out << "\n";
    out << string(48, '-') << "\n";
    out << fixed << setprecision(2);

    for (int i = 0; i < 3; i++) {
        out << left << setw(12) << KValues[i];

        for (int j = 0; j < 3; j++) {
            out << setw(12) << values[i][j];
        }

        out << "\n";
    }
}

void printExample(const Example& e, ostream& out) {
    if (!e.exists) {
        out << "No successful attack was recorded.\n";
        return;
    }

    out << "Number of tables: " << e.tables << "\n";
    out << "K: " << e.K << "\n";
    out << "L: " << e.L << "\n";
    out << "Original message (256 bits):\n" << e.originalMessage << "\n";
    out << "Target hash (16 bits):\n" << e.targetHash << "\n";
    out << "Found preimage (128 bits):\n" << e.preimage << "\n";
    out << "Hash calculations during search: " << e.hashes << "\n";
    out << "Index lookups during search: " << e.lookups << "\n";
}

int main() {
    ofstream report("result2.txt", ios::out | ios::trunc);

    if (!report.is_open()) {
        cerr << "ERROR: Cannot create results file!\n";
        return 1;
    }

    report << "HELLMAN ATTACK ON RIPEMD-320\n";
    report << "Truncated hash size: 16 bits\n";
    report << "Original message size: 256 bits\n";
    report << "Preimage size: 128 bits\n";
    report << "Experiments per configuration: " << EXPERIMENTS << "\n";

    cout << "HELLMAN ATTACK ON RIPEMD-320\n";
    cout << "Truncated hash size: 16 bits\n";
    cout << "Experiments per configuration: " << EXPERIMENTS << "\n";

    double singleResults[3][3] = {};
    double singleTheory[3][3] = {};

    double multiResults[3][3] = {};
    double multiTheory[3][3] = {};

    Example singleExample;
    Example multiExample;

    auto globalStart = chrono::steady_clock::now();

    cout << "\n========== PART 1: ONE TABLE ==========\n";
    report << "\n========== PART 1: ONE TABLE ==========\n";

    for (int i = 0; i < 3; i++) {
        for (int j = 0; j < 3; j++) {

            cout << "\nStarting configuration "
                << (i * 3 + j + 1) << " / 9\n";

            Result res = runExperiment(1, K1_VALUES[i], L_VALUES[j], singleExample, report);

            singleResults[i][j] = res.success;
            singleTheory[i][j] = res.theory;
        }
    }

    printSummaryTable("PART 1: EXPERIMENTAL SUCCESS PROBABILITY (%)", K1_VALUES, L_VALUES, singleResults, cout);
    printSummaryTable("PART 1: THEORETICAL ESTIMATE (%)", K1_VALUES, L_VALUES, singleTheory, cout);

    printExample(singleExample, cout);

    printSummaryTable("PART 1: EXPERIMENTAL SUCCESS PROBABILITY (%)", K1_VALUES, L_VALUES, singleResults, report);
    printSummaryTable("PART 1: THEORETICAL ESTIMATE (%)", K1_VALUES, L_VALUES, singleTheory, report);

    printExample(singleExample, report);

    if (RUN_PART2) {
        cout << "\n========== PART 2: MULTIPLE TABLES ==========\n";
        report << "\n========== PART 2: MULTIPLE TABLES ==========\n";

        for (int i = 0; i < 3; i++) {
            for (int j = 0; j < 3; j++) {

                cout << "\nStarting configuration "
                    << (i * 3 + j + 1) << " / 9\n";

                Result res = runExperiment(K2_VALUES[i], K2_VALUES[i], L_VALUES[j], multiExample, report);

                multiResults[i][j] = res.success;
                multiTheory[i][j] = res.theory;
            }
        }

        printSummaryTable("PART 2: EXPERIMENTAL SUCCESS PROBABILITY (%)", K2_VALUES, L_VALUES, multiResults, cout);
        printSummaryTable("PART 2: THEORETICAL ESTIMATE (%)", K2_VALUES, L_VALUES, multiTheory, cout);

        printExample(multiExample, cout);

        printSummaryTable("PART 2: EXPERIMENTAL SUCCESS PROBABILITY (%)", K2_VALUES, L_VALUES, multiResults, report);
        printSummaryTable("PART 2: THEORETICAL ESTIMATE (%)", K2_VALUES, L_VALUES, multiTheory, report);

        printExample(multiExample, report);
    }

    auto globalEnd = chrono::steady_clock::now();

    long long totalTimeMs =chrono::duration_cast<chrono::milliseconds>(globalEnd - globalStart).count();

    cout << "\nTotal execution time: " << totalTimeMs << " ms\n";
    report << "\nTotal execution time: " << totalTimeMs << " ms\n";

    report.close();

    return 0;
}
