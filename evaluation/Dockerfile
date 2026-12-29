FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
WORKDIR /app
COPY multi_agent_target.py /app/multi_agent_target.py
EXPOSE 8000
ENTRYPOINT ["python", "/app/multi_agent_target.py"]
