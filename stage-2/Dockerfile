FROM python:3.12-slim
WORKDIR /app
COPY app.py /app/app.py
ENV PORT=8080 DATA_DIR=/app/data
RUN mkdir -p /app/data
CMD ["python3", "/app/app.py"]
