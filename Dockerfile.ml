FROM python:3.11-slim

WORKDIR /app

# Prevent python from writing pyc files and buffering stdout/stderr
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

COPY python_ml/requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY python_ml/ ./

EXPOSE 5000

CMD ["python3", "run.py"]
