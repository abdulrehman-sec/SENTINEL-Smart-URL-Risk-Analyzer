from urllib.parse import urlparse
import ipaddress
import tldextract
from confusable_homoglyphs import confusables

extract_domain = tldextract.TLDExtract(suffix_list_urls=())

def analyze_url(url):

    score = 0
    threats = []

    # Parse the URL
    parsed_url = urlparse(url)

    domain = parsed_url.hostname
    path = parsed_url.path.lower()
    query = parsed_url.query.lower()
    subdomain = extract_domain(domain).subdomain.lower() if domain else ""

    try:
     ipaddress.ip_address(domain)
     is_ip = True
    except ValueError:
     is_ip = False 

    # Validate URL
    if parsed_url.scheme not in ("http", "https") or not domain:
     return {
        "valid": False,
        "error": "Invalid URL. Enter a complete URL such as https://example.com"
    }

    # Reject control characters and whitespace in the hostname
    if any(ord(char) <= 32 or ord(char) == 127 for char in domain):
     return {
        "valid": False,
        "error": "Invalid domain name."
    }

    try:
     domain.encode("idna")
    except UnicodeError:
     return {
        "valid": False,
        "error": "Invalid domain name."
    }

    # Rule 1: Check whether the domain is an IP address
    try:
        ipaddress.ip_address(domain)
        score += 25
        threats.append("URL uses an IP address instead of a domain name.")
    except ValueError:
        pass

   
           # Rule 2: Check for suspicious keywords in subdomain segments
    suspicious_keywords = [
        "login", "verify", "account", "update",
        "secure", "banking", "password", "signin"
    ]

    subdomain_labels = subdomain.replace("-", ".").split(".")

    for label in subdomain_labels:
        if label in suspicious_keywords:
            score += 5
            threats.append(
                f"Suspicious keyword in subdomain: {label}"
            )

    # Rule 3: Check HTTPS
    if parsed_url.scheme.lower() != "https":
        score += 10
        threats.append("URL does not use HTTPS.")

    # Rule 4: Check URL length
    if len(url) > 100:
        score += 10
        threats.append("URL is unusually long.")

    # Rule 5: Check suspicious symbols
    if "@" in parsed_url.netloc or "\\" in url:
        score += 10
        threats.append("URL contains suspicious symbols.")
    
    # Rule 6: Detect URL encoding
    if "%" in url:
        score += 10
        threats.append("URL contains percent-encoded characters.")

    # Rule 7: Detect potentially deceptive Unicode characters
    if confusables.is_dangerous(domain, preferred_aliases=["LATIN"]):
     score += 25
     threats.append(
        "Potential Unicode homograph attack detected."
    )
       # Rule 8: Detect brand impersonation using registered domain

    trusted_brands = [
        "paypal",
        "google",
        "facebook",
        "amazon",
        "microsoft",
        "apple",
        "netflix"
    ]

    extracted = extract_domain(domain)

    registered_label = extracted.domain.lower()
    subdomain = extracted.subdomain.lower()

    for brand in trusted_brands:

        # Check whether the registered domain imitates a brand
        brand_in_registered_domain = (
            brand in registered_label and registered_label != brand
        )

        # Check whether a brand appears misleadingly in a subdomain
        brand_in_subdomain = (
            brand in subdomain and registered_label != brand
        )

        if brand_in_registered_domain or brand_in_subdomain:
            score += 20
            threats.append(
                f"Possible brand impersonation detected: {brand}"
            )
            break
    
    # Rule 8: Detect common character substitutions in brand names
    domain_parts = domain.lower().split(".")
    substitutions = str.maketrans({
        "0": "o",
        "1": "l"
    })

    for brand in trusted_brands:
        for part in domain_parts:
            normalized_part = part.translate(substitutions)

            if normalized_part == brand and part != brand:
                score += 20
                threats.append(
                    f"Possible typosquatting detected: {part} resembles {brand}."
                )
                break
        else:
            continue

        break


    # Rule 9: Check subdomain structure
    if not is_ip and len(domain.split(".")) >= 5:
        score += 15
        threats.append("URL contains an unusually large number of subdomains.")

    # Limit score to 100
    score = min(score, 100)

    # Determine risk level
    if score >= 60:
        risk = "Dangerous"
    elif score >= 20:
        risk = "Suspicious"
    else:
        risk = "Safe"

    if not threats:
        threats.append("No suspicious indicators detected by these rules.")

    
    
    # Generate explanations for detected indicators
    explanations = []

    for threat in threats:
        if threat == "No suspicious indicators detected by these rules.":
            continue

        if "IP address" in threat:
            explanation = (
                "This URL uses a raw IP address instead of a "
                "recognizable domain name. This can be used to "
                "disguise suspicious destinations."
            )

        elif "Suspicious keyword" in threat:
            explanation = (
                "Words such as login, verify, and password can "
                "be used in phishing messages to create urgency "
                "or imitate account-related pages."
            )

        elif "HTTPS" in threat:
            explanation = (
                "The URL does not use HTTPS encryption. "
                "This means the connection may not be protected "
                "in transit."
            )

        elif "unusually long" in threat:
            explanation = (
                "Long URLs can hide suspicious parameters or "
                "make the actual destination harder to recognize."
            )

        elif "suspicious symbols" in threat:
            explanation = (
                "Certain URL symbols can be used to make a "
                "destination confusing or misleading."
            )

        elif "percent-encoded" in threat:
            explanation = (
                "Percent encoding represents URL characters "
                "using encoded values. It can sometimes obscure "
                "parts of a suspicious URL."
            )

        elif "Unicode homograph" in threat:
            explanation = (
                "This domain contains characters that visually resemble "
                "characters from another writing system. Attackers may use "
                "this technique to imitate trusted websites."
            )

        elif "brand impersonation" in threat:
            explanation = (
                "The domain contains a recognizable brand name "
                "combined with additional text. This may be an "
                "attempt to imitate a trusted website."
            )

        elif "typosquatting" in threat:
            explanation = (
                "The domain uses altered characters to resemble "
                "a recognizable brand name. This is a common "
                "domain impersonation technique."
            )

        elif "subdomains" in threat:
            explanation = (
                "The domain contains many subdomain levels. "
                "This can make the actual registered domain "
                "harder for users to identify."
            )

        else:
            explanation = (
                "This indicator may require further investigation."
            )

        explanations.append({
            "indicator": threat,
            "explanation": explanation
        })

    return {
        "valid": True,
        "url": url,
        "domain": domain,
        "score": score,
        "risk": risk,
        "threats": threats,
        "explanations": explanations
    }
