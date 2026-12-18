FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8088

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY az_member_services ./az_member_services
COPY main.py ./

RUN useradd --create-home --uid 10001 appuser
USER appuser

EXPOSE 8088

CMD ["python", "main.py"]
