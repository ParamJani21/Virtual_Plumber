"""False positive requests. Access rules live in modules/fp_manager.py."""

from flask import Blueprint, g, jsonify, request

from auth.decorators import require_admin, require_role
from modules import fp_manager, vulnerabilities
from modules.history import load_scan
from validators.input_validators import InputError, require_object, text_field

fp_bp = Blueprint('fp', __name__, url_prefix='/api/fp')


def _message(required=False):
    return text_field(require_object(request.get_json()), 'message', 2000, required=required, multiline=True)


@fp_bp.route('/requests', methods=['GET'])
def list_requests():
    return jsonify(fp_manager.list_requests(
        g.current_user, view=request.args.get('view', 'all'), status=request.args.get('status', ''),
        page=request.args.get('page', 1, type=int), per_page=request.args.get('per_page', 20, type=int)))


def _selected(data):
    """The chosen (scan, finding) pairs, from the vulnerability list or one scan. None if not found."""
    if 'vulnerability_ids' in data:
        ids = vulnerabilities.parse_ids(data['vulnerability_ids'])
        try:
            return [vulnerabilities.as_finding(g.current_user, i) for i in ids]
        except vulnerabilities.NotFound:
            return None
    ids = data.get('finding_ids')
    if not isinstance(ids, list) or not 1 <= len(ids) <= 100 or not all(isinstance(i, str) for i in ids):
        raise InputError('Select between 1 and 100 findings')
    scan = load_scan(data.get('scan_id'), g.current_user)
    if scan is None:
        return None
    findings = {str(f.get('id')): f for f in scan['findings'] if isinstance(f, dict)}
    if any(i not in findings for i in ids):
        raise InputError('Unknown finding')
    return [(scan, findings[i]) for i in dict.fromkeys(ids)]


@fp_bp.route('/requests', methods=['POST'])
def submit_requests():
    data = require_object(request.get_json())
    reason = text_field(data, 'reason', 2000, required=True, multiline=True)
    if len(reason) < 10:
        raise InputError('Explain in at least 10 characters why this is a false positive')
    selected = _selected(data)
    if selected is None:
        return jsonify({'status': 'error', 'message': 'Scan not found'}), 404

    submitted, problems = 0, []
    for scan, finding in selected:
        try:
            fp_manager.submit(g.current_user, scan, finding, reason)
            submitted += 1
        except fp_manager.FPError as e:
            problems.append(str(e))
    if not submitted:
        return jsonify({'status': 'error', 'message': problems[0]}), 409
    done = 'accepted as false positive' if g.current_user.role == 'admin' else 'submitted for review'
    message = f'{submitted} finding(s) {done}'
    if problems:
        message += f', {len(problems)} already had a request'
    return jsonify({'status': 'success', 'message': message, 'submitted': submitted}), 201


@fp_bp.route('/requests/<int:request_id>', methods=['GET'])
def request_detail(request_id):
    return jsonify(fp_manager.get_request(g.current_user, request_id))


@fp_bp.route('/requests/<int:request_id>/approve', methods=['POST'])
@require_role('admin', 'operator')
def approve(request_id):
    fp_manager.approve(g.current_user, request_id, _message())
    message = 'False positive accepted' if g.current_user.role == 'admin' else 'Forwarded to an administrator'
    return jsonify({'status': 'success', 'message': message})


@fp_bp.route('/requests/<int:request_id>/reject', methods=['POST'])
@require_role('admin', 'operator')
def reject(request_id):
    fp_manager.reject(g.current_user, request_id, _message(required=True))
    return jsonify({'status': 'success', 'message': 'Request rejected'})


@fp_bp.route('/requests/<int:request_id>/revert', methods=['POST'])
@require_admin
def revert(request_id):
    fp_manager.revert(g.current_user, request_id, _message())
    return jsonify({'status': 'success', 'message': 'The finding is reported again'})


@fp_bp.route('/pending-count', methods=['GET'])
def pending():
    return jsonify({'count': fp_manager.pending_count(g.current_user)})
