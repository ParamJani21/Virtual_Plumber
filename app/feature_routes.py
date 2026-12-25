"""Compliance evidence, sample data, attack data and the private AI assistant."""

import hashlib

from flask import Blueprint, current_app, g, jsonify, render_template, request

from auth.decorators import require_admin
from auth.utils import log_audit_event
from models.database import db
from models.vulnerability import Vulnerability
from modules import assistant, compliance, exploits, sample, vulnerabilities
from validators.input_validators import InputError, bool_field, require_object, text_field

features_bp = Blueprint('features', __name__, url_prefix='/api')


@features_bp.errorhandler(vulnerabilities.NotFound)
def _not_found(_):
    return jsonify({'status': 'error', 'message': 'Not found'}), 404


@features_bp.errorhandler(assistant.AssistantError)
@features_bp.errorhandler(sample.SampleError)
def _refused(e):
    return jsonify({'status': 'error', 'message': str(e)}), 409


# --------------------------------------------------------------- Compliance

def _evidence():
    start, end = compliance.parse_period(request.args.get('from'), request.args.get('to'))
    use_sample = request.args.get('sample') == '1'
    if use_sample and not sample.loaded():
        raise InputError('There is no sample data')
    return compliance.build(start, end, request.args.get('repository', '')[:300], use_sample)


@features_bp.route('/compliance')
@require_admin
def compliance_summary():
    evidence = _evidence()
    return jsonify({**{k: evidence[k] for k in ('start', 'end', 'repository', 'sample', 'controls')},
                    'repositories': compliance.choices(), 'sample_loaded': sample.loaded()})


@features_bp.route('/compliance/report')
@require_admin
def compliance_report():
    evidence = _evidence()
    content = render_template('compliance.html', e=evidence, user=g.current_user).encode('utf-8')
    # Lets an auditor check that the file was not changed afterwards.
    log_audit_event(action='COMPLIANCE_REPORT_EXPORTED', resource_type='report', resource_id=evidence['repository'] or 'all repositories',
                    new_value={'from': evidence['start'], 'to': evidence['end'], 'sample': evidence['sample'],
                               'sha256': hashlib.sha256(content).hexdigest()})
    response = current_app.response_class(content, mimetype='text/html')
    prefix = 'sample-' if evidence['sample'] else ''
    response.headers['Content-Disposition'] = f"attachment; filename=\"{prefix}compliance-{evidence['start']}-{evidence['end']}.html\""
    return response


# -------------------------------------------------------------- Sample data

@features_bp.route('/sample-data', methods=['POST'])
@require_admin
def change_sample_data():
    if bool_field(require_object(request.get_json()), 'loaded'):
        sample.load(g.current_user)
        log_audit_event(action='SAMPLE_DATA_LOADED', resource_type='settings')
        return jsonify({'status': 'success', 'message': 'Sample data loaded'})
    sample.remove()
    log_audit_event(action='SAMPLE_DATA_REMOVED', resource_type='settings')
    return jsonify({'status': 'success', 'message': 'Sample data removed'})


# ------------------------------------------------------------- Attack data

@features_bp.route('/settings/exploits', methods=['POST'])
@require_admin
def save_exploits():
    on, old = bool_field(require_object(request.get_json()), 'enabled'), exploits.enabled()
    exploits.set_enabled(on)
    if on != old:
        log_audit_event(action='ATTACK_DATA_UPDATED', resource_type='settings', old_value={'enabled': old}, new_value={'enabled': on})
    if not on:
        return jsonify({'status': 'success', 'message': 'Attack data is off'})
    try:
        known, _ = exploits.update()
    except exploits.ExploitDataError as e:
        return jsonify({'status': 'error', 'message': str(e)}), 502
    return jsonify({'status': 'success', 'message': f'Updated. {known} vulnerabilities are known to be used in attacks'})


# ------------------------------------------------------------ AI assistant

@features_bp.route('/settings/ai', methods=['POST'])
@require_admin
def save_ai():
    data, old = require_object(request.get_json()), assistant.get_settings()
    model = assistant.save_settings(text_field(data, 'url', 300), text_field(data, 'model', 200))
    log_audit_event(action='AI_SETTINGS_UPDATED', resource_type='settings', old_value=old, new_value=assistant.get_settings())
    return jsonify({'status': 'success', 'message': f'The assistant uses {model}' if model else 'The assistant is off'})


@features_bp.route('/settings/ai/models')
@require_admin
def ai_models():
    return jsonify({'models': assistant.list_models(request.args.get('url', '')[:300])})


@features_bp.route('/vulnerabilities/<int:vulnerability_id>/explain', methods=['POST'])
def explain_vulnerability(vulnerability_id):
    details = vulnerabilities.get_details(g.current_user, vulnerability_id)  # 404 outside the user's repositories
    answer = assistant.explain(db.session.get(Vulnerability, vulnerability_id), details)
    log_audit_event(action='AI_EXPLAINED', resource_type='vulnerability', resource_id=vulnerability_id, new_value={'model': answer['model']})
    return jsonify(answer)
