import re
from urllib.parse import urlparse, parse_qs
import numpy as np
from bs4 import BeautifulSoup

def unwrap_url(url):
    if "google.com/search" in url:
        parsed = urlparse(url)
        query_params = parse_qs(parsed.query)
        if 'q' in query_params:
            return query_params['q'][0]
    return url

def extract_urls_from_text(text):
    soup = BeautifulSoup(text, 'html.parser')
    links = [a.get('href') for a in soup.find_all('a', href=True)]
    url_pattern = re.compile(r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\(\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+')
    text_links = re.findall(url_pattern, text)
    all_links = list(set(links + text_links))
    return list(set([unwrap_url(link) for link in all_links]))

def analyze_email_content(text):
    """
    NLP Heuristic Analyzer: Scans email text for social engineering patterns.
    """
    text = text.lower()
    
    # NLP Threat Dictionaries
    urgency_keywords = ['urgent', 'immediately', '24 hours', 'suspension', 'act now', 'warning', 'compromised']
    financial_keywords = ['invoice', 'billing', 'paypal', 'bank', 'transaction', 'payment', 'credit card']
    credential_keywords = ['verify your identity', 'update your credentials', 'login', 'password reset', 'click here']
    
    urgency_score = sum(1 for word in urgency_keywords if word in text)
    financial_score = sum(1 for word in financial_keywords if word in text)
    credential_score = sum(1 for word in credential_keywords if word in text)
    
    total_threat_score = urgency_score + financial_score + credential_score
    
    is_social_engineering = total_threat_score >= 2 # Threshold for flagging text
    
    return {
        "is_threat": is_social_engineering,
        "score": total_threat_score,
        "details": f"Urgency: {urgency_score} | Financial: {financial_score} | Credential: {credential_score}"
    }

def extract_features(url):
    url = unwrap_url(url)
    if not url.startswith('http'):
        url = 'http://' + url
        
    parsed_url = urlparse(url)
    is_critical_threat = False
    
    # 1. Heuristic Firewall
    if re.search(r'(([01]?\d\d?|2[0-4]\d|25[0-5])\.){3}([01]?\d\d?|2[0-4]\d|25[0-5])', url):
        is_critical_threat = True
    shorteners = r'\b(bit\.ly|goo\.gl|shorte\.st|go2l\.ink|x\.co|ow\.ly|t\.co|tinyurl|tr\.im|is\.gd|cli\.gs)\b'
    if re.search(shorteners, parsed_url.netloc):
        is_critical_threat = True
    if "-" in parsed_url.netloc:
        is_critical_threat = True

    # Return exactly 8 features aligned with our new model
    if is_critical_threat:
        return np.array([-1] * 8).reshape(1, -1)

    # 2. Extract strictly the 8 core features
    features = []
    features.append(1) # IP address handled by heuristic
    
    if len(url) < 54: features.append(1)
    elif 54 <= len(url) <= 75: features.append(0)
    else: features.append(-1)
    
    features.append(1) # Shortener handled by heuristic
    features.append(-1 if "@" in url else 1)
    
    list_pos = [m.start() for m in re.finditer('//', url)]
    features.append(-1 if list_pos and list_pos[-1] > 6 else 1)
    
    features.append(1) # Prefix/Suffix dash handled by heuristic
    
    dot_count = parsed_url.netloc.count('.')
    if dot_count == 1: features.append(1)
    elif dot_count == 2: features.append(0)
    else: features.append(-1)
    
    features.append(-1 if "https" in parsed_url.netloc else 1)

    # NO MORE PADDING. Return exactly the 8 features.
    return np.array(features).reshape(1, -1)