FROM python:3.12-slim
RUN useradd --create-home app
WORKDIR /app
COPY . /app
RUN pip install --no-cache-dir . && chown -R app:app /app
USER app
CMD ["python3", "evaluate.py"]
