import json

from utils.config import AppConfig, ProviderConfig


def test_builtin_provider_profile_persistence_defaults(monkeypatch):
	monkeypatch.delenv('PROVIDERS', raising=False)

	config = AppConfig.load_from_env()

	# 新版 anyrouter 不再依赖浏览器登录态，profile 不需要持久化
	assert config.providers['anyrouter'].persist_profile is False
	assert config.providers['agentrouter'].persist_profile is False


def test_builtin_anyrouter_uses_bearer_checkin(monkeypatch):
	monkeypatch.delenv('PROVIDERS', raising=False)

	provider = AppConfig.load_from_env().providers['anyrouter']

	assert provider.uses_bearer_auth() is True
	assert provider.checkin_path == '/api/user/checkin'
	assert provider.login_api_path == '/api/user/login'
	# 旧签到接口在新版已 404，不能再走「查用户信息顺带签到」
	assert provider.sign_in_path is None
	assert provider.needs_manual_check_in() is False


def test_builtin_agentrouter_keeps_legacy_flow(monkeypatch):
	monkeypatch.delenv('PROVIDERS', raising=False)

	provider = AppConfig.load_from_env().providers['agentrouter']

	assert provider.uses_bearer_auth() is False
	assert provider.checkin_path is None


def test_provider_profile_persistence_can_override_builtin(monkeypatch):
	monkeypatch.setenv(
		'PROVIDERS',
		json.dumps(
			{
				'anyrouter': {'domain': 'https://anyrouter.top', 'persist_profile': False},
				'agentrouter': {'domain': 'https://agentrouter.org', 'persist_profile': True},
			}
		),
	)

	config = AppConfig.load_from_env()

	assert config.providers['anyrouter'].persist_profile is False
	assert config.providers['agentrouter'].persist_profile is True


def test_custom_provider_profile_persistence_defaults_to_false(monkeypatch):
	monkeypatch.setenv('PROVIDERS', json.dumps({'custom': {'domain': 'https://custom.example.com'}}))

	config = AppConfig.load_from_env()

	assert config.providers['custom'].persist_profile is False


def test_provider_from_dict_inherits_profile_persistence_from_defaults():
	defaults = ProviderConfig(name='custom', domain='https://old.example.com', persist_profile=True)

	provider = ProviderConfig.from_dict(
		'custom',
		{'domain': 'https://new.example.com'},
		defaults=defaults,
	)

	assert provider.persist_profile is True


def test_provider_from_dict_inherits_bearer_paths_from_builtin_defaults(monkeypatch):
	monkeypatch.setenv(
		'PROVIDERS',
		json.dumps({'anyrouter': {'domain': 'https://anyrouter.top', 'use_proxy': True}}),
	)

	provider = AppConfig.load_from_env().providers['anyrouter']

	# 只覆盖 use_proxy，其余新版字段沿用内置默认值
	assert provider.use_proxy is True
	assert provider.checkin_path == '/api/user/checkin'
	assert provider.uses_bearer_auth() is True
