import joblib
import numpy as np
import re
import socket
import whois
from datetime import datetime
from flask import Flask, render_template, request, jsonify
import tldextract
import requests

app = Flask(__name__)

model = joblib.load('model/phishing_model.pkl')
feature_names = joblib.load('model/feature_names.pkl')

def get_domain(url):
    ext = tldextract.extract(url)
    return ext.top_domain_under_public_suffix or (ext.domain + '.' + ext.suffix)

def get_ext(url):
    return tldextract.extract(url)

def fetch_page(url):
    try:
        r = requests.get(url, timeout=5, allow_redirects=True,
                         headers={'User-Agent': 'Mozilla/5.0'})
        return r
    except:
        return None

def UsingIP(url):
    # Detect any IP address including private ranges (192.168.x.x, 10.x.x.x, 172.x.x.x)
    pattern = r'(([01]?\d\d?|2[0-4]\d|25[0-5])\.){3}([01]?\d\d?|2[0-4]\d|25[0-5])'
    if re.search(pattern, url):
        return -1
    # Also check if host is a raw IP (no domain name at all)
    host = url.split('//')[-1].split('/')[0].split(':')[0]
    try:
        socket.inet_aton(host)  # valid IP address
        return -1
    except:
        return 1

def LongURL(url):
    n = len(url)
    if n < 54: return 1
    elif n <= 75: return 0
    return -1

def ShortURL(url):
    shorteners = ['bit.ly','goo.gl','tinyurl','ow.ly','t.co','is.gd',
                  'buff.ly','adf.ly','tiny.cc','cutt.ly','rb.gy','short.io']
    domain = get_domain(url).lower()
    return -1 if any(s in domain for s in shorteners) else 1

def Symbol(url):
    return -1 if '@' in url else 1

def Redirecting(url):
    return -1 if url.rfind('//') > 7 else 1

def PrefixSuffix(url):
    return -1 if '-' in get_ext(url).domain else 1

def SubDomains(url):
    ext = get_ext(url)
    sub = ext.subdomain
    if not sub or sub == 'www': return 1
    dots = sub.count('.') + 1
    if dots == 1: return 0
    return -1

def HTTPS(url):
    return 1 if url.lower().startswith('https') else -1

def DomainRegLen(url):
    try:
        domain = get_domain(url)
        w = whois.whois(domain)
        exp = w.expiration_date
        created = w.creation_date
        if isinstance(exp, list): exp = exp[0]
        if isinstance(created, list): created = created[0]
        if exp and created:
            return 1 if (exp - created).days >= 365 else -1
        return -1
    except:
        return -1

def Favicon(url, page):
    try:
        if page is None: return 1
        domain = get_domain(url)
        return 1 if domain in page.text else -1
    except:
        return 1

def NonStdPort(url):
    host = url.split('//')[-1].split('/')[0]
    return -1 if re.search(r':\d+', host) else 1

def HTTPSDomainURL(url):
    return -1 if 'https' in get_ext(url).domain.lower() else 1

def RequestURL(url, page):
    try:
        if page is None: return 1
        domain = get_domain(url)
        links = re.findall(r'src=["\']([^"\']+)["\']', page.text)
        if not links: return 1
        external = sum(1 for l in links if domain not in l and l.startswith('http'))
        ratio = external / len(links)
        if ratio < 0.22: return 1
        elif ratio < 0.61: return 0
        return -1
    except:
        return 1

def AnchorURL(url, page):
    try:
        if page is None: return 1
        domain = get_domain(url)
        anchors = re.findall(r'href=["\']([^"\']+)["\']', page.text)
        if not anchors: return 1
        unsafe = sum(1 for a in anchors
                     if domain not in a
                     and not a.startswith('#')
                     and not a.startswith('javascript'))
        ratio = unsafe / len(anchors)
        if ratio < 0.31: return 1
        elif ratio < 0.67: return 0
        return -1
    except:
        return 1

def LinksInScriptTags(url, page):
    try:
        if page is None: return 1
        domain = get_domain(url)
        tags = re.findall(r'(?:src|href)=["\']([^"\']+)["\']', page.text)
        if not tags: return 1
        external = sum(1 for t in tags if domain not in t and t.startswith('http'))
        ratio = external / len(tags)
        if ratio < 0.17: return 1
        elif ratio < 0.81: return 0
        return -1
    except:
        return 1

def ServerFormHandler(url, page):
    try:
        if page is None: return 1
        domain = get_domain(url)
        forms = re.findall(r'action=["\']([^"\']+)["\']', page.text)
        if not forms: return 1
        for f in forms:
            if f in ['', 'about:blank', '#']: return -1
            if domain not in f and f.startswith('http'): return -1
        return 1
    except:
        return 1

def InfoEmail(url, page):
    try:
        if page is None: return 1
        return -1 if 'mailto:' in page.text else 1
    except:
        return 1

def AbnormalURL(url):
    try:
        domain = get_domain(url)
        return 1 if domain in url else -1
    except:
        return -1

def WebsiteForwarding(url, page):
    try:
        if page is None: return 1
        n = len(page.history)
        if n <= 1: return 1
        elif n <= 4: return 0
        return -1
    except:
        return 1

def StatusBarCust(url, page):
    try:
        if page is None: return 1
        return -1 if 'onmouseover' in page.text.lower() else 1
    except:
        return 1

def DisableRightClick(url, page):
    try:
        if page is None: return 1
        return -1 if 'event.button==2' in page.text else 1
    except:
        return 1

def UsingPopupWindow(url, page):
    try:
        if page is None: return 1
        return -1 if 'prompt(' in page.text else 1
    except:
        return 1

def IframeRedirection(url, page):
    try:
        if page is None: return 1
        return -1 if re.search(r'<iframe', page.text, re.IGNORECASE) else 1
    except:
        return 1

def AgeofDomain(url):
    try:
        domain = get_domain(url)
        w = whois.whois(domain)
        created = w.creation_date
        if isinstance(created, list): created = created[0]
        if created:
            age = (datetime.now() - created).days
            return 1 if age >= 180 else -1
        return -1
    except:
        return -1

def DNSRecording(url):
    try:
        # Private IPs are always suspicious in URLs
        private_ip = re.search(
            r'^(192\.168\.|10\.|172\.(1[6-9]|2\d|3[01])\.)', 
            url.split('//')[-1].split('/')[0])
        if private_ip:
            return -1
        domain = get_domain(url)
        if not domain or domain == '.':
            return -1
        socket.setdefaulttimeout(3)
        socket.gethostbyname(domain)
        return 1
    except:
        return -1

def WebsiteTraffic(url):
    try:
        domain = get_domain(url).lower()
        popular = ['google','facebook','youtube','amazon','twitter',
                   'instagram','linkedin','microsoft','apple','netflix',
                   'github','wikipedia','reddit','yahoo','bing']
        return 1 if any(p in domain for p in popular) else 0
    except:
        return -1

def PageRank(url):
    try:
        domain = get_domain(url).lower()
        popular = ['google','facebook','youtube','amazon','twitter',
                   'instagram','linkedin','microsoft','apple','netflix',
                   'github','wikipedia','reddit']
        return 1 if any(p in domain for p in popular) else -1
    except:
        return -1

def GoogleIndex(url):
    try:
        r = requests.get(
            f"https://www.google.com/search?q=site:{url}",
            headers={'User-Agent': 'Mozilla/5.0'}, timeout=5)
        return 1 if 'did not match any documents' not in r.text else -1
    except:
        return 1

def LinksPointingToPage(url):
    try:
        domain = get_domain(url).lower()
        popular = ['google','facebook','youtube','amazon','twitter',
                   'github','wikipedia','microsoft']
        return 1 if any(p in domain for p in popular) else -1
    except:
        return -1

def StatsReport(url):
    phishing_hosts = [
        'at.ua','usa.cc','.tk','.co.cc','.cz.cc',
        'login-','secure-','verify-','account-update',
        'confirm-','banking-','paypal-','signin-',
        '/login/confirm','/verify/account','/secure/login',
        '/update/password','/confirm/identity'
    ]
    return -1 if any(h in url.lower() for h in phishing_hosts) else 1


def extract_all_features(url):
    if not url.startswith('http'):
        url = 'http://' + url
    page = fetch_page(url)
    features = [
        UsingIP(url), LongURL(url), ShortURL(url), Symbol(url),
        Redirecting(url), PrefixSuffix(url), SubDomains(url), HTTPS(url),
        DomainRegLen(url), Favicon(url, page), NonStdPort(url),
        HTTPSDomainURL(url), RequestURL(url, page), AnchorURL(url, page),
        LinksInScriptTags(url, page), ServerFormHandler(url, page),
        InfoEmail(url, page), AbnormalURL(url), WebsiteForwarding(url, page),
        StatusBarCust(url, page), DisableRightClick(url, page),
        UsingPopupWindow(url, page), IframeRedirection(url, page),
        AgeofDomain(url), DNSRecording(url), WebsiteTraffic(url),
        PageRank(url), GoogleIndex(url), LinksPointingToPage(url),
        StatsReport(url),
    ]
    return np.array(features).reshape(1, -1), url


@app.route('/')
def home():
    return render_template('index.html')


def rule_based_check(url):
    """
    Hard rules that override the ML model.
    Returns 'phishing', 'legitimate', or None (let ML decide).
    """
    url_lower = url.lower()

    # Rule 1: Raw IP address in URL = always phishing
    ip_pattern = r'https?://(([01]?\d\d?|2[0-4]\d|25[0-5])\.){3}([01]?\d\d?|2[0-4]\d|25[0-5])'
    if re.search(ip_pattern, url):
        return 'phishing', 97.0

    # Rule 2: Private/local IP ranges
    private = re.search(
        r'https?://(192\.168\.|10\.|172\.(1[6-9]|2\d|3[01])\.)', url)
    if private:
        return 'phishing', 98.0

    # Rule 3: Known phishing TLDs combined with suspicious keywords
    suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq', '.co.cc']
    suspicious_keywords = ['login', 'verify', 'secure', 'account',
                           'update', 'confirm', 'banking', 'paypal',
                           'signin', 'password', 'credential']
    has_bad_tld = any(t in url_lower for t in suspicious_tlds)
    has_bad_word = any(w in url_lower for w in suspicious_keywords)
    if has_bad_tld and has_bad_word:
        return 'phishing', 95.0

    # Rule 4: @ symbol in URL = always phishing
    if '@' in url:
        return 'phishing', 96.0

    # Rule 5: URL has hyphenated brand name (paypal-secure, verify-account)
    brand_spoof = re.search(
        r'(paypal|amazon|google|facebook|apple|microsoft|netflix|bank)'
        r'.{0,10}(-|\.)(secure|login|verify|account|update|confirm)',
        url_lower)
    if brand_spoof:
        return 'phishing', 97.0

    # Rule 6: Suspicious path patterns with no real domain
    bad_paths = ['/login/confirm', '/verify/account', '/secure/login',
                 '/update/password', '/confirm/identity', '/account/verify']
    ext = tldextract.extract(url)
    is_real_domain = bool(ext.domain) and bool(ext.suffix)
    if any(p in url_lower for p in bad_paths) and not is_real_domain:
        return 'phishing', 94.0

    # Rule 7: Trusted well-known domains = always legitimate
    trusted = ['google.com', 'youtube.com', 'facebook.com', 'amazon.com',
               'twitter.com', 'instagram.com', 'linkedin.com', 'github.com',
               'microsoft.com', 'apple.com', 'wikipedia.org', 'reddit.com',
               'netflix.com', 'yahoo.com', 'bing.com', 'stackoverflow.com']
    domain = get_domain(url).lower()
    if any(t == domain or domain.endswith('.' + t) for t in trusted):
        return 'legitimate', 99.0

    return None, None  # Let ML model decide


@app.route('/predict', methods=['POST'])
def predict():
    url = request.form.get('url', '').strip()
    if not url:
        return jsonify({'error': 'No URL provided'})

    if not url.startswith('http'):
        url = 'http://' + url

    try:
        # First apply hard rules
        rule_result, rule_confidence = rule_based_check(url)

        if rule_result is not None:
            # Rule override
            phishing_prob = 100 - rule_confidence if rule_result == 'legitimate' else rule_confidence
            legit_prob = rule_confidence if rule_result == 'legitimate' else 100 - rule_confidence
            result = {
                'url': url,
                'prediction': rule_result,
                'confidence': rule_confidence,
                'phishing_prob': round(100 - legit_prob, 1),
                'legitimate_prob': round(legit_prob, 1),
                'phishing_signals': 0 if rule_result == 'legitimate' else 5,
                'total_features': 30,
                'method': 'rule-based'
            }
        else:
            # Let ML model decide
            features, url = extract_all_features(url)
            prediction = model.predict(features)[0]
            probability = model.predict_proba(features)[0]
            result = {
                'url': url,
                'prediction': 'legitimate' if prediction == 1 else 'phishing',
                'confidence': round(float(max(probability)) * 100, 2),
                'phishing_prob': round(float(probability[0]) * 100, 2),
                'legitimate_prob': round(float(probability[1]) * 100, 2),
                'phishing_signals': int(np.sum(features == -1)),
                'total_features': int(features.shape[1]),
                'method': 'ml-model'
            }

        return jsonify(result)
    except Exception as e:
        return jsonify({'error': str(e)})


if __name__ == '__main__':
    app.run(debug=True)
