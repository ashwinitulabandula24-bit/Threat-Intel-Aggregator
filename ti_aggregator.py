import re
import json
import csv
import ipaddress
import hashlib
from datetime import datetime, timezone

# ==========================================
# 1. REGEX PATTERNS FOR IOC VALIDATION
# ==========================================
IP_REGEX = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
DOMAIN_REGEX = r'\b(?:[a-zA-Z0-9][-a-zA-Z0-9]{0,62}\.)+[a-zA-Z]{2,}\b'
URL_REGEX = r'https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+[^\s]*'
MD5_REGEX = r'\b[a-fA-F0-9]{32}\b'
SHA256_REGEX = r'\b[a-fA-F0-9]{64}\b'
EMAIL_REGEX = r'\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b'

# ==========================================
# 2. DATA PARSING & VALIDATION ENGINE
# ==========================================
class TIParser:
    @staticmethod
    def validate_ip(ip_str):
        try:
            ipaddress.ip_address(ip_str)
            return True
        except ValueError:
            return False

    @staticmethod
    def validate_hash(hash_str, hash_type="sha256"):
        if hash_type == "md5" and re.match(r'^' + MD5_REGEX + r'$', hash_str):
            return True
        if hash_type == "sha256" and re.match(r'^' + SHA256_REGEX + r'$', hash_str):
            return True
        return False

    @classmethod
    def extract_iocs(cls, raw_text):
        """Extracts and validates potential IOCs from raw unstructured text."""
        extracted = {
            "ip": [ip for ip in re.findall(IP_REGEX, raw_text) if cls.validate_ip(ip)],
            "url": re.findall(URL_REGEX, raw_text),
            "domain": re.findall(DOMAIN_REGEX, raw_text),
            "hash_md5": [h for h in re.findall(MD5_REGEX, raw_text)],
            "hash_sha256": [h for h in re.findall(SHA256_REGEX, raw_text)],
            "email": re.findall(EMAIL_REGEX, raw_text)
        }
        return extracted

# ==========================================
# 3. CORE AGGREGATOR ENGINE
# ==========================================
class ThreatIntelAggregator:
    def __init__(self):
        # Master repository: key = indicator string, value = dict of metadata
        self.master_inventory = {}
        self.processed_feeds_summary = {}

    def ingest_feed(self, source_name, raw_data, data_format="text"):
        """Parses and normalizes feeds from different formats."""
        # Clean UTC timestamp implementation replacing deprecated utcnow()
        timestamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        iocs_found = 0

        if data_format == "json":
            try:
                parsed_json = json.loads(raw_data)
                for item in parsed_json:
                    indicator = item.get("indicator")
                    ioc_type = item.get("type")
                    if indicator and ioc_type:
                        self._add_to_inventory(indicator, ioc_type, source_name, timestamp)
                        iocs_found += 1
            except json.JSONDecodeError:
                data_format = "text" 

        if data_format == "text" or data_format == "csv":
            extracted = TIParser.extract_iocs(raw_data)
            for ioc_type, indicators in extracted.items():
                for indicator in indicators:
                    self._add_to_inventory(indicator, ioc_type, source_name, timestamp)
                    iocs_found += 1

        self.processed_feeds_summary[source_name] = iocs_found

    def _add_to_inventory(self, indicator, ioc_type, source, timestamp):
        """Normalizes and drops entries into the master inventory map."""
        if ioc_type in ["domain", "email", "hash_md5", "hash_sha256"]:
            indicator = indicator.lower()

        if indicator not in self.master_inventory:
            self.master_inventory[indicator] = {
                "indicator": indicator,
                "type": ioc_type,
                "sources": {source},
                "first_seen": timestamp,
                "last_seen": timestamp,
                "appearance_count": 1,
                "severity": "Low"
            }
        else:
            self.master_inventory[indicator]["sources"].add(source)
            self.master_inventory[indicator]["last_seen"] = timestamp
            self.master_inventory[indicator]["appearance_count"] = len(self.master_inventory[indicator]["sources"])

    # ==========================================
    # 4. NON-AI CORRELATION ENGINE
    # ==========================================
    def correlate_and_score(self):
        """Calculates risk strictly based on cross-source frequency & rules."""
        for indicator, metadata in self.master_inventory.items():
            count = metadata["appearance_count"]
            
            if count >= 3:
                metadata["severity"] = "High"
            elif count == 2:
                metadata["severity"] = "Medium"
            else:
                metadata["severity"] = "Low"

    # ==========================================
    # 5. GENERATE TARGETED BLOCKLISTS
    # ==========================================
    def generate_blocklists(self):
        """Divides high/medium risk elements into enforcement categories."""
        blocklists = {
            "firewall_ips.txt": [],
            "webfilter_domains.txt": [],
            "edr_hashes.txt": []
        }

        for indicator, metadata in self.master_inventory.items():
            if metadata["severity"] not in ["Medium", "High"]:
                continue

            if metadata["type"] == "ip":
                blocklists["firewall_ips.txt"].append(indicator)
            elif metadata["type"] in ["domain", "url"]:
                blocklists["webfilter_domains.txt"].append(indicator)
            elif metadata["type"] in ["hash_md5", "hash_sha256"]:
                blocklists["edr_hashes.txt"].append(indicator)

        return blocklists

    # ==========================================
    # 6. REPORTING MODULE
    # ==========================================
    def generate_final_report(self):
        total_unique = len(self.master_inventory)
        severity_counts = {"High": 0, "Medium": 0, "Low": 0}
        high_risk_items = []

        for indicator, metadata in self.master_inventory.items():
            sev = metadata["severity"]
            severity_counts[sev] += 1
            if sev == "High":
                high_risk_items.append({
                    "indicator": indicator,
                    "type": metadata["type"],
                    "sources": list(metadata["sources"]),
                    "count": metadata["appearance_count"]
                })

        report = {
            "generation_time": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "feeds_processed": self.processed_feeds_summary,
            "metrics": {
                "total_unique_indicators": total_unique,
                "severity_distribution": severity_counts
            },
            "high_priority_threats": high_risk_items
        }
        return report

# ==========================================
# RUNTIME ENTRYPOINT & DEMO RUN execution
# ==========================================
if __name__ == "__main__":
    # Simulating 3 separate open-source threat feed inputs
    feed_1_osint = """
    Malicious Activity Logged:
    IP: 192.168.100.55
    Domain: bad-actors-r-us.com
    Hash: 44d88612fea8a8f36de82e1278abb02f
    """

    feed_2_cert = """
    indicator,type
    192.168.100.55,ip
    clean-site.com,domain
    e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855,hash_sha256
    """

    feed_3_abusech = json.dumps([
        {"indicator": "192.168.100.55", "type": "ip"},
        {"indicator": "bad-actors-r-us.com", "type": "domain"},
        {"indicator": "malicious-email@hacker.io", "type": "email"}
    ])

    # Initialize Engine
    aggregator = ThreatIntelAggregator()

    # Step 1, 2 & 3: Load, Parse, and Normalize feeds
    aggregator.ingest_feed("OSINT_Text_Feed", feed_1_osint, "text")
    aggregator.ingest_feed("CERT_CSV_Feed", feed_2_cert, "text") 
    aggregator.ingest_feed("AbuseCH_JSON_Feed", feed_3_abusech, "json")

    # Step 4: Run Frequency-based Correlation Engine
    aggregator.correlate_and_score()

    # Step 5: Generate Blocklists Map
    enforcement_blocklists = aggregator.generate_blocklists()

    # PHYSICAL FILE GENERATION: Save the blocklists into real files on disk
    print("=== EXPORTING BLOCKLIST ARTIFACTS ===")
    for filename, entries in enforcement_blocklists.items():
        with open(filename, "w") as file_object:
            for entry in entries:
                file_object.write(f"{entry}\n")
        print(f"[✓] Successfully saved physical file: {filename}")

    # Step 6: Fetch & Print Summary Data Report
    final_report = aggregator.generate_final_report()

    print("\n=== SYSTEM METRICS ===")
    print(json.dumps(final_report["metrics"], indent=4))

    print("\n=== HIGH PRIORITY CORRELATED IOCS ===")
    print(json.dumps(final_report["high_priority_threats"], indent=4))