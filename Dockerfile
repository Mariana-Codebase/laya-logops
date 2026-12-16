# Runs on Hugging Face Spaces (Docker SDK) or any container host.
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 \
    HF_HUB_DISABLE_XET=1 HF_HOME=/tmp/hf \
    LAYA_DEVICE=cpu SYSLOG_ENABLED=0

RUN useradd -m -u 1000 user
WORKDIR /app

COPY requirements.txt .
# CPU-only torch keeps the image ~2 GB smaller than the default CUDA build.
RUN pip install torch --index-url https://download.pytorch.org/whl/cpu \
 && pip install -r requirements.txt

COPY . .
RUN python scripts/download_model.py && mkdir -p data && chown -R user /app

USER user
EXPOSE 7860
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "7860"]
