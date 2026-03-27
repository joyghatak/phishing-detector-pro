from urllib.parse import urlparse

# Expanded blacklist (add more known phishing patterns)
blacklist = {
    "verify-paypal-login.com",
    "secure-bank-update.net",
    "login-facebook-security-alert.com",
    "account-recovery-support.com",
    "paypal-secure-login.net",
    "microsoft-support-alert.com"
}

def is_blacklisted(url):
    domain = urlparse(url).netloc.lower()
    
    # Exact blacklist match
    if domain in blacklist:
        return True
    
    # Subdomain spoofing detection (e.g., facebook.com.phishing-site.xyz)
    if (".com." in domain and not domain.endswith(".com")) or \
       (".org." in domain and not domain.endswith(".org")) or \
       (".net." in domain and not domain.endswith(".net")) or \
       (".co." in domain and not domain.endswith((".co.uk", ".co.in", ".com"))):
        return True
    
    return False