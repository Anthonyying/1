FROM python:3.13-slim AS build
RUN pip install --no-cache-dir uv==0.11.*
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev

FROM python:3.13-slim
WORKDIR /app
ENV PATH=/app/.venv/bin:$PATH PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
# var 是執行期資料的掛載點，須由非 root 使用者擁有
RUN useradd --system --uid 10001 --no-create-home sentinel \
    && install -d -o sentinel -g sentinel /app/var
COPY --from=build /app/.venv ./.venv
COPY alembic.ini docker-entrypoint.sh ./
COPY alembic ./alembic
COPY app ./app
USER sentinel
EXPOSE 8000
ENTRYPOINT ["sh", "/app/docker-entrypoint.sh"]
