# security/firewall_routes.py - Routes pour le dashboard sécurité
from flask import Blueprint, render_template, request, jsonify
from flask_login import login_required, current_user
from security.firewall import ip_manager, SecurityStatistics
from security.firewall import ids as ids_instance

firewall_bp = Blueprint('firewall', __name__)


@firewall_bp.route('/admin/firewall')
@login_required
def firewall_dashboard():
    """Dashboard de sécurité firewall"""
    if current_user.role not in ['admin', 'superadmin']:
        return "Accès non autorisé", 403
    
    stats = SecurityStatistics.get_attack_stats(7)
    status = SecurityStatistics.get_firewall_status()
    blocked_ips = ip_manager.get_blocked_ips()
    
    return render_template('admin_firewall.html',
                         stats=stats,
                         status=status,
                         blocked_ips=blocked_ips)


@firewall_bp.route('/admin/firewall/unblock', methods=['POST'])
@login_required
def unblock_ip():
    """API pour débloquer une IP"""
    if current_user.role not in ['admin', 'superadmin']:
        return jsonify({'error': 'Non autorisé'}), 403
    
    ip_address = request.json.get('ip_address')
    if not ip_address:
        return jsonify({'error': 'IP requise'}), 400
    
    if ip_manager.unblock_ip(ip_address):
        ids_instance.reset_behavior(ip_address)
        return jsonify({'success': True, 'message': f'IP {ip_address} débloquée'})
    
    return jsonify({'error': 'Erreur lors du déblocage'}), 500


@firewall_bp.route('/admin/firewall/block', methods=['POST'])
@login_required
def block_ip():
    """API pour bloquer une IP manuellement"""
    if current_user.role not in ['admin', 'superadmin']:
        return jsonify({'error': 'Non autorisé'}), 403
    
    ip_address = request.json.get('ip_address')
    reason = request.json.get('reason', 'Blocage manuel')
    duration = request.json.get('duration', 60)
    
    if not ip_address:
        return jsonify({'error': 'IP requise'}), 400
    
    if ip_manager.block_ip(ip_address, reason, duration):
        return jsonify({'success': True, 'message': f'IP {ip_address} bloquée'})
    
    return jsonify({'error': 'Erreur lors du blocage'}), 500


@firewall_bp.route('/admin/firewall/stats')
@login_required
def firewall_stats():
    """API pour les statistiques en temps réel"""
    if current_user.role not in ['admin', 'superadmin']:
        return jsonify({'error': 'Non autorisé'}), 403
    
    stats = SecurityStatistics.get_attack_stats(7)
    status = SecurityStatistics.get_firewall_status()
    
    return jsonify({
        'stats': stats,
        'status': status
    })