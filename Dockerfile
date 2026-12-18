FROM nginx:1.27-alpine
RUN apk add --no-cache nodejs
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY server/stats.js /srv/stats.js
COPY start.sh /start.sh
COPY . /usr/share/nginx/html
RUN rm -rf /usr/share/nginx/html/Dockerfile /usr/share/nginx/html/nginx.conf /usr/share/nginx/html/start.sh /usr/share/nginx/html/server && chmod +x /start.sh
VOLUME /data
EXPOSE 80
CMD ["/start.sh"]
