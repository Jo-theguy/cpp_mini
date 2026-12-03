// ============================================================================
//  Network Traffic Log Analyzer and Anomaly Detector  -  FULL PROJECT
//  Part A: LogAnalyzer      (summaries / statistics)
//  Part B: AnomalyDetector  (suspicious activity)
//
//  Build:  g++ -std=c++17 -Wall -Wextra -o project network_traffic_project.cpp
//  Run:    ./project traffic.log        (Windows: .\project.exe traffic.log)
//
//  Log line format (CSV, 7 fields):
//    timestamp,src_ip,dst_ip,dst_port,protocol,bytes,status
//    2026-11-10 10:00:01,192.168.1.5,10.0.0.8,80,TCP,512,OK
// ============================================================================
#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstddef>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

// ---------------------------------------------------------------------------
// 1. DATA STRUCTURES
// ---------------------------------------------------------------------------

// One parsed line of the log (shared contract with the Log Analyzer part).
struct LogEntry {
    std::string timestamp;   // "YYYY-MM-DD HH:MM:SS"
    std::string srcIp;
    std::string dstIp;
    int         dstPort = 0;
    std::string protocol;    // TCP / UDP / ...
    long long   bytes   = 0;
    std::string status;      // OK / FAILED
};

// One detected problem.
struct Anomaly {
    std::string type;        // e.g. "HIGH_FREQUENCY"
    std::string source;      // IP address responsible
    std::string details;     // human-readable explanation
    int         severity;    // 1 = low, 2 = medium, 3 = high
};

// All tunable limits in one place.
struct Thresholds {
    int    maxRequestsPerMinute = 30;   // per source IP
    int    maxDistinctPorts     = 15;   // per source IP (port scan)
    int    maxFailedAttempts    = 5;    // per source IP (brute force)
    double sigmaMultiplier      = 3.0;  // bytes > mean + 3 * stddev
};

// ---------------------------------------------------------------------------
// 2. TEMPLATES AND HELPERS
// ---------------------------------------------------------------------------

// Template 1 - frequency analysis: counts each distinct item.
template <typename Key>
std::unordered_map<Key, int> countFrequency(const std::vector<Key>& items) {
    std::unordered_map<Key, int> freq;
    for (const auto& item : items) ++freq[item];
    return freq;
}

// Template 2 - top-N: sorts a frequency map by count, highest first.
template <typename K, typename V>
std::vector<std::pair<K, V>> topN(const std::unordered_map<K, V>& m, std::size_t n) {
    std::vector<std::pair<K, V>> v(m.begin(), m.end());
    std::sort(v.begin(), v.end(),
              [](const std::pair<K, V>& a, const std::pair<K, V>& b) {
                  return a.second > b.second;
              });
    if (v.size() > n) v.resize(n);
    return v;
}

std::string toUpper(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return std::toupper(c); });
    return s;
}

std::string trim(const std::string& s) {
    std::size_t start = 0, end = s.size();
    while (start < end && std::isspace(static_cast<unsigned char>(s[start]))) ++start;
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
    return s.substr(start, end - start);
}

// Converts "how many times over the limit" into a 1-3 severity score.
int severityFor(double ratio) {
    if (ratio >= 3.0) return 3;
    if (ratio >= 2.0) return 2;
    return 1;
}

// Splits a CSV line into a LogEntry. Throws on a malformed line.
LogEntry parseLogLine(const std::string& line) {
    std::vector<std::string> fields;
    std::stringstream ss(line);
    std::string token;
    while (std::getline(ss, token, ',')) fields.push_back(token);

    if (fields.size() != 7) {
        throw std::invalid_argument("expected 7 fields but found " +
                                    std::to_string(fields.size()));
    }
    LogEntry e;
    e.timestamp = fields[0];
    e.srcIp     = fields[1];
    e.dstIp     = fields[2];
    e.dstPort   = std::stoi(fields[3]);    // may throw
    e.protocol  = fields[4];
    e.bytes     = std::stoll(fields[5]);   // may throw
    e.status    = fields[6];
    return e;
}

// ---------------------------------------------------------------------------
// 3A. THE LOG ANALYZER CLASS  (Part A - summaries and statistics)
// ---------------------------------------------------------------------------
class LogAnalyzer {
public:
    void load(const std::vector<LogEntry>& entries) { logs_ = entries; }

    // Prints the summary to the screen and also saves it to a file.
    void analyze(const std::string& reportPath) const {
        std::ostringstream out;
        buildReport(out);
        std::cout << out.str();

        std::ofstream file(reportPath);
        if (!file) throw std::runtime_error("cannot open report file for writing: " + reportPath);
        file << out.str();
    }

private:
    void buildReport(std::ostream& out) const {
        out << "LOG ANALYSIS SUMMARY\n====================\n";
        if (logs_.empty()) {
            out << "No entries to analyse.\n\n";
            return;
        }

        // ---- basic totals ----
        long long totalBytes = 0, maxBytes = 0;
        int okCount = 0, failCount = 0;
        for (const auto& e : logs_) {
            totalBytes += e.bytes;
            maxBytes = std::max(maxBytes, e.bytes);
            if (toUpper(e.status) == "FAILED") ++failCount; else ++okCount;
        }
        out << "Total requests     : " << logs_.size() << "\n";
        out << "Successful / Failed: " << okCount << " / " << failCount << "\n";
        out << "Total data moved   : " << totalBytes << " bytes\n";
        out << "Average per request: " << totalBytes / static_cast<long long>(logs_.size()) << " bytes\n";
        out << "Largest transfer   : " << maxBytes << " bytes\n";
        auto byTime = [](const LogEntry& a, const LogEntry& b) { return a.timestamp < b.timestamp; };
        auto earliest = std::min_element(logs_.begin(), logs_.end(), byTime);
        auto latest   = std::max_element(logs_.begin(), logs_.end(), byTime);
        out << "Earliest / latest  : " << earliest->timestamp << "  /  "
            << latest->timestamp << "\n\n";

        // ---- protocol breakdown (std::map keeps keys sorted) ----
        std::map<std::string, int> byProtocol;
        for (const auto& e : logs_) ++byProtocol[toUpper(e.protocol)];
        out << "Protocol breakdown:\n";
        for (const auto& kv : byProtocol) {
            double pct = 100.0 * kv.second / logs_.size();
            out << "  " << std::left << std::setw(6) << kv.first << std::right
                << std::setw(6) << kv.second << "  (" << std::fixed << std::setprecision(1)
                << pct << "%)\n";
        }
        out << "\n";

        // ---- top source IPs, destination IPs, ports (frequency analysis) ----
        std::vector<std::string> src, dst;
        std::vector<int> ports;
        for (const auto& e : logs_) {
            src.push_back(e.srcIp);
            dst.push_back(e.dstIp);
            ports.push_back(e.dstPort);
        }
        printTop(out, "Top 5 source IPs", topN(countFrequency(src), 5));
        printTop(out, "Top 5 destination IPs", topN(countFrequency(dst), 5));
        printTop(out, "Top 5 destination ports", topN(countFrequency(ports), 5));

        // ---- traffic per hour (first 13 chars of timestamp = "YYYY-MM-DD HH") ----
        std::map<std::string, int> perHour;
        for (const auto& e : logs_) {
            if (e.timestamp.size() >= 13) ++perHour[e.timestamp.substr(0, 13)];
        }
        out << "Requests per hour:\n";
        std::string busiest;
        int busiestCount = 0;
        for (const auto& kv : perHour) {
            out << "  " << kv.first << ":00  " << kv.second << "\n";
            if (kv.second > busiestCount) { busiestCount = kv.second; busiest = kv.first; }
        }
        out << "Busiest hour: " << busiest << ":00 (" << busiestCount << " requests)\n\n";
    }

    // Template helper: prints a list of (key, count) pairs for any key type.
    template <typename K>
    static void printTop(std::ostream& out, const std::string& title,
                         const std::vector<std::pair<K, int>>& items) {
        out << title << ":\n";
        for (const auto& p : items) {
            out << "  " << std::left << std::setw(18) << p.first << std::right
                << std::setw(6) << p.second << "\n";
        }
        out << "\n";
    }

    std::vector<LogEntry> logs_;
};

// ---------------------------------------------------------------------------
// 3B. THE ANOMALY DETECTOR CLASS
// ---------------------------------------------------------------------------
class AnomalyDetector {
public:
    explicit AnomalyDetector(Thresholds t = Thresholds()) : th_(t) {}

    void load(const std::vector<LogEntry>& entries) {
        logs_ = entries;
        anomalies_.clear();
    }

    const std::vector<Anomaly>& results() const { return anomalies_; }

    void detectAll() {
        anomalies_.clear();
        detectHighFrequency();
        detectPortScan();
        detectRepeatedFailures();
        detectLargeTransfers();

        // Most serious first; ties broken by type then source.
        std::sort(anomalies_.begin(), anomalies_.end(),
                  [](const Anomaly& a, const Anomaly& b) {
                      if (a.severity != b.severity) return a.severity > b.severity;
                      if (a.type != b.type) return a.type < b.type;
                      return a.source < b.source;
                  });
    }

    void writeReport(const std::string& path) const {
        std::ofstream out(path);
        if (!out) throw std::runtime_error("cannot open report file for writing: " + path);

        out << "ANOMALY REPORT\n==============\n";
        out << "Entries analysed : " << logs_.size() << "\n";
        out << "Anomalies found  : " << anomalies_.size() << "\n\n";
        out << std::left << std::setw(4) << "Sev" << std::setw(20) << "Type"
            << std::setw(18) << "Source" << "Details\n";
        out << std::string(80, '-') << "\n";
        for (const auto& a : anomalies_) {
            out << std::left << std::setw(4) << a.severity << std::setw(20) << a.type
                << std::setw(18) << a.source << a.details << "\n";
        }
    }

private:
    // Rule 1: too many requests from one IP within one minute
    void detectHighFrequency() {
        std::vector<std::string> keys;   // "ip|YYYY-MM-DD HH:MM"
        keys.reserve(logs_.size());
        for (const auto& e : logs_) keys.push_back(e.srcIp + "|" + e.timestamp.substr(0, 16));

        auto freq = countFrequency(keys);
        for (const auto& kv : freq) {
            if (kv.second > th_.maxRequestsPerMinute) {
                std::size_t bar = kv.first.find('|');
                std::string ip = kv.first.substr(0, bar);
                std::string minute = kv.first.substr(bar + 1);
                double ratio = static_cast<double>(kv.second) / th_.maxRequestsPerMinute;
                anomalies_.push_back({"HIGH_FREQUENCY", ip,
                    std::to_string(kv.second) + " requests during minute " + minute +
                    " (limit " + std::to_string(th_.maxRequestsPerMinute) + ")",
                    severityFor(ratio)});
            }
        }
    }

    // Rule 2: one IP touching many different ports (port scan)
    void detectPortScan() {
        std::unordered_map<std::string, std::set<int>> portsBySource;
        for (const auto& e : logs_) portsBySource[e.srcIp].insert(e.dstPort);

        for (const auto& kv : portsBySource) {
            int distinct = static_cast<int>(kv.second.size());
            if (distinct > th_.maxDistinctPorts) {
                double ratio = static_cast<double>(distinct) / th_.maxDistinctPorts;
                anomalies_.push_back({"PORT_SCAN", kv.first,
                    "contacted " + std::to_string(distinct) + " distinct ports (limit " +
                    std::to_string(th_.maxDistinctPorts) + ")",
                    severityFor(ratio * 1.5)});
            }
        }
    }

    // Rule 3: many FAILED statuses from one IP (brute force)
    void detectRepeatedFailures() {
        std::vector<std::string> failedSources;
        for (const auto& e : logs_) {
            if (toUpper(e.status) == "FAILED") failedSources.push_back(e.srcIp);
        }
        auto freq = countFrequency(failedSources);
        for (const auto& kv : freq) {
            if (kv.second > th_.maxFailedAttempts) {
                double ratio = static_cast<double>(kv.second) / th_.maxFailedAttempts;
                anomalies_.push_back({"REPEATED_FAILURES", kv.first,
                    std::to_string(kv.second) + " failed attempts (limit " +
                    std::to_string(th_.maxFailedAttempts) + ")",
                    severityFor(ratio * 1.5)});
            }
        }
    }

    // Rule 4: unusually large transfer (statistical outlier)
    void detectLargeTransfers() {
        if (logs_.size() < 2) return;

        double sum = 0.0;
        for (const auto& e : logs_) sum += static_cast<double>(e.bytes);
        double mean = sum / logs_.size();

        double sqDiff = 0.0;
        for (const auto& e : logs_) {
            double d = static_cast<double>(e.bytes) - mean;
            sqDiff += d * d;
        }
        double stddev = std::sqrt(sqDiff / logs_.size());
        if (stddev == 0.0) return;   // all transfers identical

        double limit = mean + th_.sigmaMultiplier * stddev;
        for (const auto& e : logs_) {
            if (static_cast<double>(e.bytes) > limit) {
                double z = (static_cast<double>(e.bytes) - mean) / stddev;
                anomalies_.push_back({"LARGE_TRANSFER", e.srcIp,
                    std::to_string(e.bytes) + " bytes to " + e.dstIp + ":" +
                    std::to_string(e.dstPort) + " at " + e.timestamp + " (" +
                    std::to_string(static_cast<int>(z)) + " std-devs above mean)",
                    severityFor(z / th_.sigmaMultiplier)});
            }
        }
    }

    Thresholds            th_;
    std::vector<LogEntry> logs_;
    std::vector<Anomaly>  anomalies_;
};

// ---------------------------------------------------------------------------
// 4. FILE READING AND MAIN
// ---------------------------------------------------------------------------

// Reads the log file. Bad lines are skipped and counted, not fatal.
std::vector<LogEntry> readLogFile(const std::string& path, int& skipped) {
    std::ifstream in(path);
    if (!in) throw std::runtime_error("cannot open log file: " + path);

    std::vector<LogEntry> entries;
    std::string line;
    int lineNo = 0;
    skipped = 0;

    while (std::getline(in, line)) {
        ++lineNo;
        line = trim(line);
        if (line.empty() || line[0] == '#') continue;   // blank / comment

        try {
            entries.push_back(parseLogLine(line));
        } catch (const std::exception& ex) {
            ++skipped;
            std::cerr << "  [warn] line " << lineNo << " skipped: " << ex.what() << "\n";
        }
    }
    return entries;
}

int main(int argc, char* argv[]) {
    std::string logPath = (argc > 1) ? argv[1] : "traffic.log";

    try {
        int skipped = 0;
        std::vector<LogEntry> entries = readLogFile(logPath, skipped);
        std::cout << "Loaded " << entries.size() << " entries (" << skipped
                  << " bad lines skipped)\n\n";

        // ---- Part A: Log Analyzer ----
        LogAnalyzer analyzer;
        analyzer.load(entries);
        analyzer.analyze("analysis_report.txt");

        // ---- Part B: Anomaly Detector ----
        Thresholds th;                    // change fields here to tune
        AnomalyDetector detector(th);
        detector.load(entries);
        detector.detectAll();

        const auto& found = detector.results();
        std::cout << "ANOMALY DETECTION\n=================\n";
        std::cout << "Anomalies found: " << found.size() << "\n";
        for (const auto& a : found) {
            std::cout << "  [sev " << a.severity << "] " << a.type << "  "
                      << a.source << "  -  " << a.details << "\n";
        }

        detector.writeReport("anomaly_report.txt");
        std::cout << "\nReports written to analysis_report.txt and anomaly_report.txt\n";
    } catch (const std::exception& ex) {
        std::cerr << "Error: " << ex.what() << "\n";
        return 1;
    }
    return 0;
}
