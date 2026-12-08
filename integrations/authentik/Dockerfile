FROM python:3.13-slim
WORKDIR /integration
RUN pip install --no-cache-dir 'psycopg[binary]==3.3.9' 'psycopg-pool==3.3.3'
COPY controller.py inventory.sql ./
CMD ["python", "controller.py"]
