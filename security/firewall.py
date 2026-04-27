# security/firewall.py - Intelligent Firewall System (WAF + IDS)
import re
import time
import hashlib
from functools import wraps
from datetime import datetime, timedelta
from flask import request, jsonify, g, current_app
from flask_login import current_user
from database.db import get_db_connection

# =====================================================
# 🔐 WEB APPLICATION FIREWALL (WAF) - COEUR
# =====================================================

class WebApplicationFirewall:
    """Pare-feu applicatif intelligent avec détection avancée"""
    
    # Patterns d'attaque
    SQL_INJECTION_PATTERNS = [
        r"(?i)(%27)|(')|(--)|(%23)|(#)",
        r"(?i)(OR\s+\d+\s*=\s*\d+)",
        r"(?i)(UNION\s+SELECT)",
        r"(?i)(DROP\s+TABLE)",
        r"(?i)(INSERT\s+INTO)",
        r"(?i)(DELETE\s+FROM)",
        r"(?i)(UPDATE\s+.*SET)",
        r"(?i)(SELECT\s+.*FROM)",
        r"(?i)(xp_cmdshell)",
        r"(?i)(exec\s+\()",
    ]
    
    XSS_PATTERNS = [
        r"(?i)(<script)",
        r"(?i)(javascript:)",
        r"(?i)(onload=)",
        r"(?i)(onerror=)",
        r"(?i)(alert\()",
        r"(?i)(<iframe)",
        r"(?i)(<object)",
        r"(?i)(<embed)",
        r"(?i)(<img\s+src)",
        r"(?i)(document\.cookie)",
        r"(?i)(localStorage)",
    ]
    
    PATH_TRAVERSAL_PATTERNS = [
        r"\.\./",
        r"\.\.\\",
        r"\.\.%",
        r"\.\.%252f",
    ]
    
    COMMAND_INJECTION_PATTERNS = [
        r"(?i)(;\s*ls)",
        r"(?i)(;\s*cat)",
        r"(?i)(;\s*dir)",
        r"(?i)(\|\s*cat)",
        r"(?i)(\|\s*ls)",
        r"(?i)(`.*`)",
        r"(?i)(\$\(.*\))",
        r"(?i)(\|\|\s*\w+)",
        r"(?i)(&&\s*\w+)",
    ]
    
    SUSPICIOUS_HEADERS = [
        "X-Forwarded-For",
        "X-Real-IP",
        "CF-Connecting-IP",
        "X-Originating-IP",
    ]
    
    BAD_USER_AGENTS = [
        "sqlmap",
        "nikto",
        "nmap",
        "burp",
        "wget",
        "curl",
        "python-requests",
        "go-http-client",
    ]
    
    def __init__(self):
        self.blocked_ips_cache = {}
        self.request_history = {}
        self.risk_scores = {}
    
    @staticmethod
    def detect_attack(data):
        """Détection multi-couches des attaques"""
        if not data:
            return {'detected': False, 'type': None, 'pattern': None}
        
        data_str = str(data).lower()
        
        # SQL Injection
        for pattern in WebApplicationFirewall.SQL_INJECTION_PATTERNS:
            if re.search(pattern, data_str, re.IGNORECASE):
                return {'detected': True, 'type': 'SQL_INJECTION', 'pattern': pattern}
        
        # XSS
        for pattern in WebApplicationFirewall.XSS_PATTERNS:
            if re.search(pattern, data_str, re.IGNORECASE):
                return {'detected': True, 'type': 'XSS', 'pattern': pattern}
        
        # Path Traversal
        for pattern in WebApplicationFirewall.PATH_TRAVERSAL_PATTERNS:
            if re.search(pattern, data_str, re.IGNORECASE):
                return {'detected': True, 'type': 'PATH_TRAVERSAL', 'pattern': pattern}
        
        # Command Injection
        for pattern in WebApplicationFirewall.COMMAND_INJECTION_PATTERNS:
            if re.search(pattern, data_str, re.IGNORECASE):
                return {'detected': True, 'type': 'COMMAND_INJECTION', 'pattern': pattern}
        
        return {'detected': False, 'type': None, 'pattern': None}
    
    @staticmethod
    def scan_request():
        """Analyse complète de la requête"""
        threats = []
        risk_score = 0
        
        # Scanner les paramètres GET
        for key, value in request.args.items():
            result = WebApplicationFirewall.detect_attack(value)
            if result['detected']:
                threats.append({
                    'location': f'GET[{key}]',
                    'type': result['type'],
                    'value': value[:100],
                    'pattern': result['pattern']
                })
                risk_score += 30
        
        # Scanner les paramètres POST
        if request.form:
            for key, value in request.form.items():
                result = WebApplicationFirewall.detect_attack(value)
                if result['detected']:
                    threats.append({
                        'location': f'POST[{key}]',
                        'type': result['type'],
                        'value': value[:100],
                        'pattern': result['pattern']
                    })
                    risk_score += 30
        
        # Scanner le JSON
        if request.is_json:
            try:
                data = request.get_json()
                if data:
                    for key, value in data.items():
                        result = WebApplicationFirewall.detect_attack(str(value))
                        if result['detected']:
                            threats.append({
                                'location': f'JSON[{key}]',
                                'type': result['type'],
                                'value': str(value)[:100],
                                'pattern': result['pattern']
                            })
                            risk_score += 30
            except:
                pass
        
        # Scanner les headers
        user_agent = request.headers.get('User-Agent', '')
        for bad_ua in WebApplicationFirewall.BAD_USER_AGENTS:
            if bad_ua.lower() in user_agent.lower():
                threats.append({
                    'location': 'User-Agent',
                    'type': 'SUSPICIOUS_USER_AGENT',
                    'value': user_agent[:100],
                    'pattern': bad_ua
                })
                risk_score += 20
        
        # Scanner le chemin de la requête
        path_result = WebApplicationFirewall.detect_attack(request.path)
        if path_result['detected']:
            threats.append({
                'location': 'URL_PATH',
                'type': path_result['type'],
                'value': request.path,
                'pattern': path_result['pattern']
            })
            risk_score += 40
        
        return {
            'threats': threats,
            'risk_score': min(risk_score, 100),
            'is_malicious': len(threats) > 0 or risk_score >= 30
        }


# =====================================================
# 🧠 INTELLIGENT DETECTION SYSTEM (IDS)
# =====================================================

class IntrusionDetectionSystem:
    """Système de détection d'intrusions comportemental"""
    
    def __init__(self):
        self.ip_behavior = {}
        self.attack_signatures = {}
    
    def update_behavior(self, ip_address, action, details=None):
        """Met à jour le comportement d'une IP"""
        now = time.time()
        
        if ip_address not in self.ip_behavior:
            self.ip_behavior[ip_address] = {
                'first_seen': now,
                'requests': [],
                'failed_logins': 0,
                'attacks_detected': 0,
                'suspicious_activities': [],
                'risk_score': 0
            }
        
        behavior = self.ip_behavior[ip_address]
        behavior['requests'].append(now)
        
        # Nettoyer l'historique (garder 5 dernières minutes)
        cutoff = now - 300
        behavior['requests'] = [t for t in behavior['requests'] if t > cutoff]
        
        if action == 'LOGIN_FAILED':
            behavior['failed_logins'] += 1
            behavior['risk_score'] += 10
        
        elif action == 'ATTACK_DETECTED':
            behavior['attacks_detected'] += 1
            behavior['risk_score'] += 30
            behavior['suspicious_activities'].append({
                'time': now,
                'type': 'attack',
                'details': details
            })
        
        elif action == 'SUSPICIOUS_PATTERN':
            behavior['risk_score'] += 15
            behavior['suspicious_activities'].append({
                'time': now,
                'type': 'suspicious',
                'details': details
            })
        
        # Calcul du score final
        request_rate = len(behavior['requests']) / 5  # requêtes par minute
        if request_rate > 20:  # plus de 20 req/min
            behavior['risk_score'] += int(request_rate)
        
        return behavior['risk_score']
    
    def get_risk_level(self, ip_address):
        """Retourne le niveau de risque d'une IP"""
        if ip_address not in self.ip_behavior:
            return 'low', 0
        
        score = self.ip_behavior[ip_address]['risk_score']
        
        if score >= 80:
            return 'critical', score
        elif score >= 50:
            return 'high', score
        elif score >= 25:
            return 'medium', score
        else:
            return 'low', score
    
    def should_block(self, ip_address):
        """Détermine si une IP doit être bloquée"""
        level, score = self.get_risk_level(ip_address)
        
        # Critères de blocage
        if level == 'critical':
            return True, f"Risque critique: {score} points"
        
        if ip_address in self.ip_behavior:
            behavior = self.ip_behavior[ip_address]
            if behavior['failed_logins'] >= 5:
                return True, f"Trop de tentatives échouées: {behavior['failed_logins']}"
            if behavior['attacks_detected'] >= 3:
                return True, f"Trop d'attaques détectées: {behavior['attacks_detected']}"
        
        return False, None
    
    def reset_behavior(self, ip_address):
        """Réinitialise le comportement d'une IP"""
        if ip_address in self.ip_behavior:
            del self.ip_behavior[ip_address]


# =====================================================
# 🚫 IP BLOCKING MANAGER
# =====================================================

class IPBlockingManager:
    """Gestionnaire de blocage d'IPs"""
    
    @staticmethod
    def is_blocked(ip_address):
        """Vérifie si une IP est bloquée"""
        conn = get_db_connection()
        if not conn:
            return False
        
        cursor = conn.cursor()
        cursor.execute("""
            SELECT 1 FROM Blocked_IPs 
            WHERE ip_address = %s AND (expires_at IS NULL OR expires_at > NOW())
        """, (ip_address,))
        blocked = cursor.fetchone() is not None
        cursor.close()
        conn.close()
        return blocked
    
    @staticmethod
    def block_ip(ip_address, reason, duration_minutes=60, risk_score=0):
        """Bloque une IP automatiquement"""
        conn = get_db_connection()
        if not conn:
            return False
        
        cursor = conn.cursor()
        expires_at = datetime.now() + timedelta(minutes=duration_minutes)
        
        # Vérifier si déjà bloquée
        cursor.execute("SELECT 1 FROM Blocked_IPs WHERE ip_address = %s", (ip_address,))
        if cursor.fetchone():
            cursor.execute("""
                UPDATE Blocked_IPs 
                SET reason = %s, expires_at = %s, blocked_at = NOW()
                WHERE ip_address = %s
            """, (reason, expires_at, ip_address))
        else:
            cursor.execute("""
                INSERT INTO Blocked_IPs (ip_address, reason, expires_at)
                VALUES (%s, %s, %s)
            """, (ip_address, reason, expires_at))
        
        conn.commit()
        cursor.close()
        conn.close()
        
        # Logger le blocage
        from database.db import log_system_action
        log_system_action(None, 'BLOCKED_IP', ip_address, f"Auto-block: {reason} (score: {risk_score})")
        
        return True
    
    @staticmethod
    def unblock_ip(ip_address):
        """Débloque une IP"""
        conn = get_db_connection()
        if not conn:
            return False
        
        cursor = conn.cursor()
        cursor.execute("DELETE FROM Blocked_IPs WHERE ip_address = %s", (ip_address,))
        conn.commit()
        cursor.close()
        conn.close()
        
        from database.db import log_system_action
        log_system_action(None, 'IP_UNBLOCKED', ip_address, "IP débloquée par admin")
        
        return True
    
    @staticmethod
    def get_blocked_ips():
        """Récupère la liste des IPs bloquées"""
        conn = get_db_connection()
        if not conn:
            return []
        
        cursor = conn.cursor(dictionary=True)
        cursor.execute("""
            SELECT * FROM Blocked_IPs 
            WHERE expires_at IS NULL OR expires_at > NOW()
            ORDER BY blocked_at DESC
        """)
        ips = cursor.fetchall()
        cursor.close()
        conn.close()
        return ips


# =====================================================
# 🔧 MIDDLEWARE FLASK & DECORATORS
# =====================================================

# Instances globales
waf = WebApplicationFirewall()
ids = IntrusionDetectionSystem()
ip_manager = IPBlockingManager()

def firewall_middleware():
    """Middleware exécuté avant chaque requête"""
    ip_address = request.remote_addr
    
    # Vérifier si IP est bloquée
    if ip_manager.is_blocked(ip_address):
        from database.db import log_system_action
        log_system_action(None, 'BLOCKED_REQUEST', ip_address, f"Requête bloquée vers {request.path}")
        return jsonify({
            'error': 'Accès refusé. Votre IP a été bloquée.',
            'status': 403,
            'message': 'Contactez l\'administrateur'
        }), 403
    
    # Analyser la requête
    scan_result = waf.scan_request()
    
    # Mettre à jour le comportement de l'IP
    if scan_result['is_malicious']:
        ids.update_behavior(ip_address, 'ATTACK_DETECTED', scan_result['threats'])
        
        # Logger l'attaque
        from database.db import log_system_action
        for threat in scan_result['threats']:
            log_system_action(
                None, 
                'ATTACK_DETECTED', 
                ip_address, 
                f"Type: {threat['type']} | Location: {threat['location']} | Value: {threat['value']}"
            )
        
        # Vérifier si blocage nécessaire
        risk_level, risk_score = ids.get_risk_level(ip_address)
        
        if risk_level == 'critical' or scan_result['risk_score'] >= 70:
            ip_manager.block_ip(
                ip_address, 
                f"Attaque détectée: {scan_result['threats'][0]['type'] if scan_result['threats'] else 'Unknown'}",
                duration_minutes=120,
                risk_score=risk_score
            )
            return jsonify({'error': 'Requête bloquée - Activité suspecte détectée'}), 403
        
        return jsonify({'error': 'Requête suspecte détectée'}), 400
    
    # Vérifier le rate limiting
    request_rate = len(ids.ip_behavior.get(ip_address, {}).get('requests', []))
    if request_rate > 60:  # plus de 60 requêtes/minute
        ids.update_behavior(ip_address, 'SUSPICIOUS_PATTERN', f"Rate limit: {request_rate} req/min")
        if request_rate > 100:
            ip_manager.block_ip(ip_address, "Rate limit excessif", duration_minutes=30)
            return jsonify({'error': 'Trop de requêtes - IP bloquée temporairement'}), 429
    
    # Stocker les infos dans g pour after_request
    g.scan_result = scan_result
    g.ip_address = ip_address
    
    return None  # Continuation normale


def security_required(roles=None, permissions=None):
    """
    Décorateur pour sécuriser les routes sensibles
    Utilisation: @security_required(roles=['admin', 'superadmin'])
    """
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            ip_address = request.remote_addr
            
            # Vérifier authentification
            if not current_user.is_authenticated:
                from database.db import log_system_action
                log_system_action(None, 'UNAUTHORIZED_ACCESS', ip_address, f"Tentative accès: {request.path}")
                return jsonify({'error': 'Authentification requise'}), 401
            
            # Vérifier les rôles
            if roles and current_user.role not in roles:
                from database.db import log_system_action
                log_system_action(current_user.id, 'ACCESS_DENIED', ip_address, f"Role {current_user.role} non autorisé pour {request.path}")
                return jsonify({'error': 'Permissions insuffisantes'}), 403
            
            # Log accès aux routes sensibles
            if '/admin' in request.path or '/api' in request.path:
                from database.db import log_system_action
                log_system_action(current_user.id, 'SENSITIVE_ACCESS', ip_address, f"Accès à {request.path}")
            
            return f(*args, **kwargs)
        return decorated_function
    return decorator


# =====================================================
# 📊 STATISTICS & DASHBOARD
# =====================================================

class SecurityStatistics:
    """Statistiques de sécurité pour le dashboard admin"""
    
    @staticmethod
    def get_attack_stats(days=7):
        """Statistiques des attaques des X derniers jours"""
        conn = get_db_connection()
        if not conn:
            return {}
        
        cursor = conn.cursor(dictionary=True)
        
        # Attaques par type
        cursor.execute("""
            SELECT 
                SUBSTRING_INDEX(SUBSTRING_INDEX(details, 'Type: ', -1), ' |', 1) as attack_type,
                COUNT(*) as count
            FROM SystemLogs
            WHERE action = 'ATTACK_DETECTED'
            AND timestamp >= DATE_SUB(NOW(), INTERVAL %s DAY)
            GROUP BY attack_type
            ORDER BY count DESC
        """, (days,))
        attacks_by_type = cursor.fetchall()
        
        # Attaques par jour
        cursor.execute("""
            SELECT 
                DATE(timestamp) as date,
                COUNT(*) as count
            FROM SystemLogs
            WHERE action = 'ATTACK_DETECTED'
            AND timestamp >= DATE_SUB(NOW(), INTERVAL %s DAY)
            GROUP BY DATE(timestamp)
            ORDER BY date ASC
        """, (days,))
        attacks_by_day = cursor.fetchall()
        
        # Top IPs attaquantes
        cursor.execute("""
            SELECT 
                ip_address,
                COUNT(*) as attack_count,
                MAX(timestamp) as last_attack
            FROM SystemLogs
            WHERE action = 'ATTACK_DETECTED'
            AND timestamp >= DATE_SUB(NOW(), INTERVAL %s DAY)
            GROUP BY ip_address
            ORDER BY attack_count DESC
            LIMIT 10
        """, (days,))
        top_attackers = cursor.fetchall()
        
        cursor.close()
        conn.close()
        
        return {
            'attacks_by_type': attacks_by_type,
            'attacks_by_day': attacks_by_day,
            'top_attackers': top_attackers
        }
    
    @staticmethod
    def get_firewall_status():
        """Statut du firewall"""
        blocked_ips = ip_manager.get_blocked_ips()
        
        # Compter les attaques des dernières 24h
        conn = get_db_connection()
        if not conn:
            return {'blocked_ips_count': len(blocked_ips), 'attacks_24h': 0}
        
        cursor = conn.cursor()
        cursor.execute("""
            SELECT COUNT(*) FROM SystemLogs
            WHERE action IN ('ATTACK_DETECTED', 'BLOCKED_IP')
            AND timestamp >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
        """)
        attacks_24h = cursor.fetchone()[0]
        cursor.close()
        conn.close()
        
        return {
            'blocked_ips_count': len(blocked_ips),
            'attacks_24h': attacks_24h,
            'waf_active': True,
            'ids_active': True
        }