FROM python:3.11-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && \
    apt-get install -y tshark && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Instalando as bibliotecas DIRETAMENTE, sem depender do requirements.txt
RUN pip install --no-cache-dir streamlit pandas plotly openai

COPY WireShark_detector.py .

EXPOSE 8501

CMD ["python", "-m", "streamlit", "run", "WireShark_detector.py", "--server.port=8501", "--server.address=0.0.0.0"]