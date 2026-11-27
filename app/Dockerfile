FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends build-essential git \
    && rm -rf /var/lib/apt/lists/*

# CPU-only torch keeps the image far smaller; remove this line to use CUDA builds
RUN pip install torch --index-url https://download.pytorch.org/whl/cpu

COPY requirements.txt .
RUN pip install -r requirements.txt && (python -m spacy download en_core_web_sm || true)

COPY . .
EXPOSE 7860
CMD ["python", "app.py"]
