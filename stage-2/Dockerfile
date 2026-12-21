FROM python:3.12-slim

WORKDIR /app

COPY versions.py planner.py store.py dashboard.py server.py ./

RUN mkdir -p /app/data

ENV PORT=8080
ENV EXPOSURE_DB=/app/data/exposure.db
ENV EXPOSURE_SQLITE_SYNC=NORMAL
ENV PYTHONUNBUFFERED=1

EXPOSE 8080

CMD ["python", "-u", "server.py"]
