FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
COPY pyproject.toml ./
COPY src ./src
RUN pip install ".[api,llm]" && useradd --create-home app
USER app
ENV SOCAGENT_ALLOW_REMOTE=1
EXPOSE 8000
CMD ["python", "-m", "socagent_lab.cli", "serve", "--host", "0.0.0.0", "--port", "8000"]
