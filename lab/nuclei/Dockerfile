FROM projectdiscovery/nuclei:latest

USER root

RUN apk add --no-cache python3

COPY worker.py /opt/nuclei-worker/worker.py

ENTRYPOINT ["python3", "/opt/nuclei-worker/worker.py"]
