"""新版 Bearer 鉴权与签到接口的单元测试。"""

import sys
from pathlib import Path

import httpx

project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

from utils import api
from utils.config import AccountConfig, ProviderConfig, load_accounts_config


def make_provider(**overrides) -> ProviderConfig:
	params = {
		'name': 'anyrouter',
		'domain': 'https://anyrouter.top',
		'login_path': '/sign-in',
		'sign_in_path': None,
		'login_api_path': '/api/user/login',
		'checkin_path': '/api/user/checkin',
	}
	params.update(overrides)
	return ProviderConfig(**params)


class FakeClient:
	"""最小可用的 httpx.Client 替身：按顺序返回预置响应。"""

	def __init__(self, *, get=None, post=None):
		self._get = list(get or [])
		self._post = list(post or [])
		self.get_calls = []
		self.post_calls = []

	def get(self, url, **kwargs):
		self.get_calls.append((url, kwargs))
		return self._get.pop(0)

	def post(self, url, **kwargs):
		self.post_calls.append((url, kwargs))
		return self._post.pop(0)


def json_response(payload, status_code: int = 200) -> httpx.Response:
	return httpx.Response(status_code, json=payload)


def test_bearer_provider_mode_detection():
	provider = make_provider()

	assert provider.uses_bearer_auth() is True
	assert provider.needs_password_login() is True


def test_legacy_provider_does_not_use_bearer_mode():
	legacy = ProviderConfig(name='agentrouter', domain='https://agentrouter.org', sign_in_path=None)

	assert legacy.uses_bearer_auth() is False
	assert legacy.needs_manual_check_in() is False


def test_build_bearer_headers_only_carries_authorization():
	headers = api.build_bearer_headers(make_provider(), 'nap_abc', referer_path='/profile')

	assert headers['Authorization'] == 'Bearer nap_abc'
	assert headers['Referer'] == 'https://anyrouter.top/profile'
	assert 'new-api-user' not in headers


def test_describe_failure_maps_known_error_shapes():
	unauthorized = api.describe_failure({'code': 'AUTH_UNAUTHORIZED', 'message': 'Unauthorized'}, 401)
	credentials = api.describe_failure({'message': 'Username or password is incorrect'}, 200)
	turnstile = api.describe_failure({'message': 'Turnstile verification failed'}, 200)
	not_json = api.describe_failure(None, 200)

	assert unauthorized.code == 'unauthorized'
	assert credentials.code == 'invalid_credentials'
	assert turnstile.code == 'verification_required'
	assert not_json.code == 'unexpected_response'


def test_login_with_password_returns_token():
	provider = make_provider()
	client = FakeClient(
		post=[
			json_response(
				{
					'success': True,
					'data': {
						'access_token': 'jwt-token',
						'access_expires_at': 1796174880,
						'user': {'id': 213195},
					},
				}
			)
		]
	)

	auth = api.login_with_password(client, provider, 'user', 'pwd')

	assert isinstance(auth, api.ApiAuth)
	assert auth.access_token == 'jwt-token'
	assert auth.source == 'password'
	assert auth.user_id == '213195'
	assert client.post_calls[0][1]['json'] == {'username': 'user', 'password': 'pwd'}
	assert client.post_calls[0][1]['params'] == {'turnstile': ''}


def test_login_with_password_reports_bad_credentials():
	provider = make_provider()
	client = FakeClient(post=[json_response({'message': 'Username or password is incorrect, or user has been banned'})])

	failure = api.login_with_password(client, provider, 'user', 'wrong')

	assert isinstance(failure, api.ApiFailure)
	assert failure.code == 'invalid_credentials'


def test_resolve_auth_prefers_access_token():
	provider = make_provider()
	client = FakeClient()
	account = AccountConfig(cookies=None, access_token='nap_pat', password='pwd', username='user')

	auth = api.resolve_auth(client, account, provider)

	assert isinstance(auth, api.ApiAuth)
	assert auth.source == 'access_token'
	assert client.post_calls == []


def test_resolve_auth_falls_back_to_password_login():
	provider = make_provider()
	client = FakeClient(post=[json_response({'success': True, 'data': {'access_token': 'jwt'}})])
	account = AccountConfig(cookies=None, username='user', password='pwd')

	auth = api.resolve_auth(client, account, provider)

	assert isinstance(auth, api.ApiAuth)
	assert auth.source == 'password'


def test_resolve_auth_removes_need_for_api_user():
	provider = make_provider()
	client = FakeClient()
	account = AccountConfig(cookies=None, access_token='nap_pat', api_user=None)

	auth = api.resolve_auth(client, account, provider)

	assert isinstance(auth, api.ApiAuth)


def test_submit_checkin_parses_awarded_quota():
	provider = make_provider()
	client = FakeClient(
		post=[
			json_response(
				{
					'success': True,
					'message': 'Check-in successful',
					'data': {'checkin_date': '2026-12-02', 'quota_awarded': 12500000},
				}
			)
		]
	)

	outcome = api.submit_checkin(client, provider, {'Authorization': 'Bearer x'})

	assert outcome.status == 'checked_in'
	assert outcome.quota_awarded == 25.0
	assert outcome.success is True


def test_submit_checkin_treats_already_checked_as_success():
	provider = make_provider()
	client = FakeClient(post=[json_response({'success': False, 'message': 'Already checked in today'})])

	outcome = api.submit_checkin(client, provider, {})

	assert outcome.status == 'already_checked_in'
	assert outcome.success is True


def test_submit_checkin_reports_real_failure():
	provider = make_provider()
	client = FakeClient(post=[json_response({'success': False, 'message': 'Check-in disabled'}, 403)])

	outcome = api.submit_checkin(client, provider, {})

	assert outcome.status == 'failed'
	assert outcome.success is False
	assert outcome.message


def test_fetch_checkin_status_and_today_flags():
	provider = make_provider()
	today = api.site_now().strftime('%Y-%m-%d')
	client = FakeClient(
		get=[
			json_response(
				{
					'success': True,
					'data': {
						'enabled': True,
						'stats': {
							'checked_in_today': True,
							'records': [{'checkin_date': today, 'quota_awarded': 12500000}],
						},
					},
				}
			)
		]
	)

	status = api.fetch_checkin_status(client, provider, {})

	assert status['enabled'] is True
	assert api.is_checked_in_today(status) is True
	assert api.today_awarded(status) == 25.0
	assert client.get_calls[0][1]['params'] == {'month': api.current_month()}


def test_fetch_checkin_status_returns_none_on_bad_payload():
	provider = make_provider()
	client = FakeClient(get=[httpx.Response(200, text='<html>acw challenge</html>')])

	assert api.fetch_checkin_status(client, provider, {}) is None


def test_current_month_uses_site_timezone():
	month = api.current_month()

	assert len(month) == 7 and month[4] == '-'


def test_account_config_accepts_access_token_without_api_user(monkeypatch):
	monkeypatch.setenv(
		'ANYROUTER_ACCOUNTS',
		json_dumps([{'name': 'main', 'access_token': 'nap_abc'}]),
	)

	accounts = load_accounts_config()

	assert accounts is not None
	assert accounts[0].access_token == 'nap_abc'
	assert accounts[0].has_bearer_credentials() is True


def test_account_config_accepts_username_field(monkeypatch):
	monkeypatch.setenv(
		'ANYROUTER_ACCOUNTS',
		json_dumps([{'username': 'linuxdo_1', 'password': 'pwd'}]),
	)

	accounts = load_accounts_config()

	assert accounts is not None
	assert accounts[0].get_login_identifier() == 'linuxdo_1'
	assert accounts[0].has_login_credentials() is True


def test_account_config_rejects_account_without_any_credential(monkeypatch):
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', json_dumps([{'name': 'main'}]))

	assert load_accounts_config() is None


def json_dumps(value) -> str:
	import json

	return json.dumps(value)
