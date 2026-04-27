# app.py - Version complète avec Firewall Intelligent
from flask import Flask, render_template, request
from flask_login import LoginManager
import logging
import os


# =====================================================
# DÉMARRER LE MONITORING SYSTÈME (BACKGROUND)
# =====================================================
from monitoring.system_monitor import monitor

# Démarrer la collecte automatique toutes les 10 secondes
monitor.start_background_collection(interval_seconds=10)
print("✅ System monitoring started (collect every 10 seconds)")

# =====================================================
# CRÉATION DE L'APPLICATION
# =====================================================
app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'neurosecure_secret_key_2024')

# Configuration du logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)
from security.firewall_routes import firewall_bp
app.register_blueprint(firewall_bp)

# =====================================================
# FLASK-LOGIN CONFIGURATION
# =====================================================
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'auth.login'
login_manager.login_message = 'Veuillez vous connecter pour accéder à cette page'
login_manager.login_message_category = 'warning'

# ============================================================
# USER LOADER
# ============================================================
try:
    from models.user import User
    @login_manager.user_loader
    def load_user(user_id):
        return User.get(user_id)
    logger.info("✅ User model loaded successfully")
except ImportError:
    logger.warning("User model not found - authentication may not work")

# ============================================================
# FIREWALL INTELLIGENT - MIDDLEWARE
# ============================================================
try:
    from security.firewall import firewall_middleware
    
    @app.before_request
    def before_request():
        # Ne pas analyser les requêtes statiques
        if request.path.startswith('/static'):
            return None
        
        # Ne pas analyser les pages de login/register
        if request.path.startswith('/auth/login') or request.path.startswith('/auth/register'):
            return None
        
        # Appliquer le firewall sur toutes les autres routes
        result = firewall_middleware()
        if result:
            return result
        
        return None
    
    logger.info("✅ Firewall middleware registered")
    
    # Enregistrer le blueprint firewall
    from security.firewall_routes import firewall_bp
    app.register_blueprint(firewall_bp)
    logger.info("✅ Firewall routes registered")
    
except ImportError as e:
    logger.warning(f"⚠️ Firewall module not found: {e}")
except Exception as e:
    logger.error(f"❌ Error loading firewall: {e}")

# ============================================================
# REGISTER BLUEPRINTS
# ============================================================

# Dashboard blueprint (tout le code admin_dashboard)
try:
    from dashboard import dashboard_bp
    app.register_blueprint(dashboard_bp)
    logger.info("✅ Dashboard blueprint registered")
except ImportError as e:
    logger.warning(f"Dashboard blueprint not found: {e}")

# Autres blueprints existants
try:
    from routes.auth_routes import auth_bp
    from routes.patient_routes import patient_bp
    from routes.doctor_routes import doctor_bp
    from routes.admin_routes import admin_bp
    
    app.register_blueprint(auth_bp, url_prefix='/auth')
    app.register_blueprint(patient_bp, url_prefix='/patient')
    app.register_blueprint(doctor_bp, url_prefix='/doctor')
    app.register_blueprint(admin_bp, url_prefix='/admin')
    logger.info("✅ All blueprints registered successfully")
except ImportError as e:
    logger.warning(f"Some blueprints not found: {e}")

# ============================================================
# ROUTES PRINCIPALES
# ============================================================

@app.route('/')
def home():
    """Page d'accueil"""
    return render_template('home.html')

@app.route('/health')
def health_check():
    """Health check pour monitoring"""
    return {'status': 'ok', 'message': 'NeuroSecure is running', 'firewall': 'active'}

# ============================================================
# MAIN
# ============================================================

if __name__ == '__main__':
    debug_mode = os.environ.get('FLASK_DEBUG', 'True').lower() == 'true'
    
    print("=" * 50)
    print("🚀 NEUROSECURE HOSPITAL SYSTEM")
    print("=" * 50)
    print(f"📍 Server: http://127.0.0.1:5000")
    print(f"🛡️ Firewall Intelligent: ACTIVE")
    print(f"📊 Monitoring: ACTIVE")
    print("=" * 50)
    
    app.run(
        debug=debug_mode,
        host='0.0.0.0',
        port=5000,
        threaded=True
    )