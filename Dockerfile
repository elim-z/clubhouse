FROM python:3.12-slim
WORKDIR /app
RUN pip install --no-cache-dir gunicorn==23.0.0 \
    && useradd --system --create-home clubhouse \
    && mkdir /data \
    && chown clubhouse:clubhouse /data
COPY clubhouse.py style.css production.py ./
ENV CLUBHOUSE_DB=/data/clubhouse.sqlite3
ENV CLUBHOUSE_SECURE=1
USER clubhouse
EXPOSE 8000
CMD ["gunicorn", "--workers", "1", "--threads", "4", "--bind", "0.0.0.0:8000", "production:app"]
