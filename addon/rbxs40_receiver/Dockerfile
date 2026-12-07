FROM python:3.12-alpine
RUN apk add --no-cache ffmpeg && pip install --no-cache-dir paho-mqtt
COPY clip_receiver.py rbx_snapshot.py rbxdecode.py decode_tables.pkl /
COPY run.sh /run.sh
RUN chmod a+x /run.sh
CMD [ "/run.sh" ]
