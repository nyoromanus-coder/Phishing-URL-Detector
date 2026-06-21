import re
import tldextract

def extract_features(url):
    features = {}

    # 1. URL length
    features['url_length'] = len(url)

    # 2. Number of dots
    features['num_dots'] = url.count('.')

    # 3. Number of hyphens
    features['num_hyphens'] = url.count('-')

    # 4. Number of slashes
    features['num_slashes'] = url.count('/')

    # 5. Number of @ symbols
    features['num_at'] = url.count('@')

    # 6. Number of question marks
    features['num_question'] = url.count('?')

    # 7. Number of equals signs
    features['num_equals'] = url.count('=')

    # 8. Number of underscores
    features['num_underscores'] = url.count('_')

    # 9. Has IP address
    features['has_ip'] = 1 if re.search(
        r'(\d{1,3}\.){3}\d{1,3}', url) else 0

    # 10. Uses HTTPS
    features['has_https'] = 1 if url.startswith('https') else 0

    # 11. URL has suspicious keywords
    suspicious_words = ['login', 'verify', 'secure', 'account',
                        'update', 'banking', 'confirm', 'paypal',
                        'ebay', 'password', 'signin', 'free']
    features['has_suspicious_words'] = 1 if any(
        w in url.lower() for w in suspicious_words) else 0

    # 12. Domain length
    ext = tldextract.extract(url)
    features['domain_length'] = len(ext.domain)

    # 13. Number of subdomains
    features['num_subdomains'] = len(
        ext.subdomain.split('.')) if ext.subdomain else 0

    # 14. Has www
    features['has_www'] = 1 if 'www' in url.lower() else 0

    # 15. Path length
    try:
        path = url.split('/', 3)[3] if url.count('/') >= 3 else ''
        features['path_length'] = len(path)
    except:
        features['path_length'] = 0

    # 16. Number of digits in URL
    features['num_digits'] = sum(c.isdigit() for c in url)

    # 17. Has port number
    features['has_port'] = 1 if re.search(r':\d+', url) else 0

    return features