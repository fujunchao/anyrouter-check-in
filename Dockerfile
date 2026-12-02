# syntax=docker/dockerfile:1
# AnyRouter / AgentRouter 自动签到镜像
FROM python:3.11-slim-bookworm

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PYTHONIOENCODING=utf-8 \
    TZ=Asia/Shanghai \
    UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1 \
    CLOAKBROWSER_CACHE_DIR=/opt/cloakbrowser \
    CHECKIN_HEADLESS=true \
    CHECKIN_BROWSER_PROFILE_DIR=/data/browser_profiles

# Chromium 运行所需的系统库 + 中文字体
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl tzdata \
      fonts-noto-color-emoji fonts-freefont-ttf fonts-wqy-zenhei fonts-unifont \
      libnss3 libnspr4 libatk1.0-0 libatk-bridge2.0-0 libcups2 libdrm2 \
      libxkbcommon0 libxcomposite1 libxdamage1 libxfixes3 libxrandr2 libgbm1 \
      libpango-1.0-0 libcairo2 libasound2 libx11-6 libxcb1 libxext6 libglib2.0-0 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

RUN pip install --no-cache-dir uv

COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev

# 预下载 stealth Chromium（约 500MB，装进镜像，避免每次运行都下载）
RUN uv run python -m cloakbrowser install

COPY . .

RUN useradd -m -u 10001 checker \
    && mkdir -p /data/browser_profiles \
    && chown -R checker:checker /data /app /opt/cloakbrowser

USER checker

ENTRYPOINT ["/app/.venv/bin/python", "/app/checkin.py"]
