"""新版 new-api 的 HTTP 鉴权与签到接口。

anyrouter.top 2026-12 改版后：

* 认证从 session cookie 改成 `Authorization: Bearer <token>`：
  既可以是面板「账户安全」里生成的访问令牌（nap_…），也可以是账号密码登录换来的 JWT。
* 签到从「查用户信息顺带签」改成显式接口：
    GET  {domain}{checkin_path}?month=YYYY-MM   查询今日是否已签
    POST {domain}{checkin_path}                 执行签到
* WAF（acw_sc__v2 等）仍然存在，必须先由浏览器拿到 cookie；本模块只负责「拿到 cookie 之后」的 HTTP 部分。
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Literal

import httpx

from utils.debug import debug_print

if TYPE_CHECKING:
	from utils.config import AccountConfig, ProviderConfig

# new-api 额度单位：500000 额度 = 1 美元
QUOTA_SCALE = 500_000
# 站点按北京时间切日、切月，CI 跑在 UTC 上时必须显式换算
SITE_TIMEZONE = timezone(timedelta(hours=8))
ALREADY_CHECKED_KEYWORDS = (
	'already checked in',
	'already signed',
	'already checked',
	'已签到',
	'已经签到',
	'重复签到',
)


@dataclass(frozen=True)
class ApiAuth:
	"""已经拿到手的 Bearer 凭据。"""

	access_token: str
	source: Literal['access_token', 'password']
	expires_at: int | None = None
	user_id: str | None = None


@dataclass(frozen=True)
class ApiFailure:
	"""鉴权或接口调用失败，code 用于上层决定要不要提醒用户人工处理。"""

	code: str
	message: str


@dataclass(frozen=True)
class CheckinOutcome:
	"""一次签到的结果。quota_awarded 已换算成美元。"""

	status: Literal['checked_in', 'already_checked_in', 'disabled', 'failed']
	quota_awarded: float = 0.0
	message: str = ''

	@property
	def success(self) -> bool:
		"""已签到、今日已签、站点关闭签到都算「无需再处理」。"""
		return self.status in {'checked_in', 'already_checked_in', 'disabled'}


def site_now() -> datetime:
	"""站点所在时区的当前时间。"""
	return datetime.now(SITE_TIMEZONE)


def current_month() -> str:
	"""站点时区下的当月，形如 2026-12。"""
	return site_now().strftime('%Y-%m')


def _json_or_none(response: httpx.Response) -> dict | None:
	try:
		payload = response.json()
	except (json.JSONDecodeError, ValueError):
		return None
	return payload if isinstance(payload, dict) else None


def _message_of(payload: dict | None) -> str:
	if not payload:
		return ''
	return str(payload.get('message_key') or payload.get('message') or '').strip()


def describe_failure(payload: dict | None, status_code: int) -> ApiFailure:
	"""把接口返回映射成可读的失败原因，便于通知里直接告诉用户该怎么办。"""
	if payload is None:
		return ApiFailure(
			'unexpected_response',
			f'HTTP {status_code}，返回的不是 JSON（可能被 WAF 或网关拦截了）',
		)
	message = _message_of(payload)
	lowered = message.lower()
	code = str(payload.get('code') or '')
	if 'turnstile' in lowered or 'captcha' in lowered or 'verify' in lowered:
		return ApiFailure('verification_required', message)
	if 'incorrect' in lowered or 'banned' in lowered or 'invalid password' in lowered:
		return ApiFailure('invalid_credentials', message)
	if 'too many' in lowered or 'rate limit' in lowered or status_code == 429:
		return ApiFailure('rate_limited', message)
	if code == 'AUTH_UNAUTHORIZED' or status_code == 401:
		return ApiFailure('unauthorized', message or '凭据无效或已过期')
	return ApiFailure('unexpected_response', message or f'HTTP {status_code}')


def build_bearer_headers(provider: ProviderConfig, access_token: str, *, referer_path: str = '/') -> dict[str, str]:
	"""新版接口统一需要的请求头。注意：不要再带 new-api-user 之类的旧头。"""
	return {
		'Authorization': f'Bearer {access_token}',
		'Accept': 'application/json, text/plain, */*',
		'Content-Type': 'application/json',
		'X-Requested-With': 'XMLHttpRequest',
		'Referer': f'{provider.domain}{referer_path}',
		'Origin': provider.domain,
	}


def login_with_password(
	client: httpx.Client,
	provider: ProviderConfig,
	identifier: str,
	password: str,
) -> ApiAuth | ApiFailure:
	"""账号密码换 access_token（JWT，约 15 分钟有效，够一次签到用）。"""
	if not provider.login_api_path:
		return ApiFailure('unsupported', f'站点 {provider.domain} 未配置登录接口')
	url = f'{provider.domain}{provider.login_api_path}'
	debug_print(f'[INFO] 通过密码登录接口获取 token: {url}')
	try:
		response = client.post(
			url,
			params={'turnstile': ''},
			json={'username': identifier, 'password': password},
			timeout=30,
		)
	except httpx.HTTPError as exc:
		return ApiFailure('network_error', f'登录请求失败: {exc}')
	payload = _json_or_none(response)
	if response.status_code != 200 or not payload or not payload.get('success'):
		return describe_failure(payload, response.status_code)
	data = payload.get('data') or {}
	token = data.get('access_token')
	if not token:
		return ApiFailure('unexpected_response', '登录成功但没有返回 access_token')
	user = data.get('user') or {}
	user_id = user.get('id')
	return ApiAuth(
		access_token=str(token),
		source='password',
		expires_at=data.get('access_expires_at'),
		user_id=str(user_id) if user_id is not None else None,
	)


def resolve_auth(client: httpx.Client, account: AccountConfig, provider: ProviderConfig) -> ApiAuth | ApiFailure:
	"""优先用面板生成的访问令牌，没有才退回账号密码登录。"""
	if account.access_token:
		return ApiAuth(access_token=account.access_token, source='access_token', user_id=account.api_user)
	if not provider.needs_password_login():
		return ApiFailure('missing_credentials', '缺少 access_token，且该站点不支持账号密码登录')
	identifier = account.get_login_identifier()
	if not identifier or not account.password:
		return ApiFailure('missing_credentials', '缺少 access_token，也没有配置账号密码')
	return login_with_password(client, provider, identifier, account.password)


def fetch_checkin_status(
	client: httpx.Client,
	provider: ProviderConfig,
	headers: dict[str, str],
	*,
	month: str | None = None,
) -> dict | None:
	"""查询签到状态，返回接口里的 data 段（含 enabled / stats）。"""
	if not provider.checkin_path:
		return None
	url = f'{provider.domain}{provider.checkin_path}'
	try:
		response = client.get(url, params={'month': month or current_month()}, headers=headers, timeout=30)
	except httpx.HTTPError as exc:
		print(f'[WARN] 查询签到状态失败: {exc}')
		return None
	payload = _json_or_none(response)
	if response.status_code != 200 or not payload or not payload.get('success'):
		failure = describe_failure(payload, response.status_code)
		print(f'[WARN] 查询签到状态失败: {failure.message}')
		return None
	data = payload.get('data')
	return data if isinstance(data, dict) else None


def is_checked_in_today(status: dict | None) -> bool:
	"""今日是否已经签到。"""
	if not status:
		return False
	stats = status.get('stats') or {}
	return bool(stats.get('checked_in_today'))


def today_awarded(status: dict | None) -> float:
	"""从签到记录里取今天的奖励额度（用于「今天已经签过」时仍然报出金额）。"""
	if not status:
		return 0.0
	stats = status.get('stats') or {}
	today = site_now().strftime('%Y-%m-%d')
	for record in stats.get('records') or []:
		if not isinstance(record, dict):
			continue
		if record.get('checkin_date') == today:
			return round(float(record.get('quota_awarded') or 0) / QUOTA_SCALE, 2)
	return 0.0


def submit_checkin(client: httpx.Client, provider: ProviderConfig, headers: dict[str, str]) -> CheckinOutcome:
	"""执行签到。接口是幂等的：今天签过会返回 success=false + Already checked in today。"""
	if not provider.checkin_path:
		return CheckinOutcome('failed', message='站点未配置签到接口')
	url = f'{provider.domain}{provider.checkin_path}'
	try:
		response = client.post(url, headers=headers, timeout=30)
	except httpx.HTTPError as exc:
		return CheckinOutcome('failed', message=f'签到请求失败: {exc}')
	payload = _json_or_none(response)
	if response.status_code != 200 or not payload:
		failure = describe_failure(payload, response.status_code)
		return CheckinOutcome('failed', message=failure.message)
	if payload.get('success'):
		data = payload.get('data') or {}
		awarded = float(data.get('quota_awarded') or 0)
		message = str(payload.get('message') or '签到成功')
		return CheckinOutcome('checked_in', quota_awarded=round(awarded / QUOTA_SCALE, 2), message=message)
	message = _message_of(payload)
	lowered = message.lower()
	if any(keyword in lowered for keyword in ALREADY_CHECKED_KEYWORDS):
		return CheckinOutcome('already_checked_in', message=message)
	failure = describe_failure(payload, response.status_code)
	return CheckinOutcome('failed', message=failure.message)
