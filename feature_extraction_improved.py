from urllib.parse import urlparse
import re

SUSPICIOUS_WORDS = [
    "login", "verify", "update", "secure", "account", "bank", "confirm", "signin",
    "payment", "alert", "auth", "support", "password", "reset", "urgent", "claim",
    "recover", "suspended", "action", "required", "verification", "verification"
]

BRANDS = ["google", "facebook", "amazon", "paypal", "microsoft", "apple", "netflix", 
          "bank", "chase", "wellsfargo", "hsbc"]

LEGITIMATE_DOMAINS = {
    "github.com", "google.com", "facebook.com", "microsoft.com", "apple.com", 
    "paypal.com", "amazon.com", "netflix.com", "bankofamerica.com", "chase.com",
    "wellsfargo.com", "hsbc.com"
}

def is_legitimate_domain(domain):
    domain = domain.lower()
    if domain in LEGITIMATE_DOMAINS:
        return True
    for legit in LEGITIMATE_DOMAINS:
        if domain.endswith(f".{legit}") or domain == legit:
            return True
    if domain.endswith((".edu", ".gov", ".gov.in", ".ac.in")):
        return True
    return False

def extract_features(url):
    url = url.lower().strip()
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
    
    parsed = urlparse(url)
    domain = parsed.netloc
    if '@' in domain:
        domain = domain.split('@')[-1]

    url_length = len(url)
    domain_length = len(domain)
    path_length = len(parsed.path)
    num_dots = domain.count(".")
    num_hyphens = domain.count("-")
    num_slashes = max(0, url.count("/") - 2)

    has_https = 1 if parsed.scheme == "https" else 0
    has_ip = 1 if re.search(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", domain) else 0
    has_at = 1 if '@' in parsed.netloc else 0
    has_double_slash = 1 if url.count("//") > 1 else 0

    domain_lower = domain.lower()

    suspicious_word_count = sum(1 for word in SUSPICIOUS_WORDS if word in url or word in domain_lower)

    # Very aggressive brand + suspicious combo
    brand_in_domain = 0
    for brand in BRANDS:
        if brand in domain_lower and not is_legitimate_domain(domain_lower):
            if any(s in domain_lower for s in ["login", "support", "verify", "account", "recover", "verification"]):
                brand_in_domain = 4   # Maximum boost
            else:
                brand_in_domain = 2
            break

    has_spoof = any(x in domain for x in [".com.", ".net.", ".org."]) and not domain.endswith((".com", ".net", ".org"))
    abnormal_subdomain = 1 if (num_dots > 3 or has_spoof or brand_in_domain >= 2) else 0

    return [
        url_length,
        domain_length,
        path_length,
        num_dots,
        num_hyphens,
        num_slashes,
        has_https,
        has_ip,
        suspicious_word_count + (brand_in_domain * 3),   # Heavy boost
        brand_in_domain,
        abnormal_subdomain,
        has_at,
        has_double_slash
    ]