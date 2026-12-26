FROM node:20
WORKDIR /app
COPY . .
RUN cd server && npm install
ENV PORT=8080
EXPOSE 8080
CMD ["node", "server/server.js"]
