FROM node:20-alpine

# Install iproute2 (untuk perintah ss) dan docker-cli (untuk membaca container host)
RUN apk add --no-cache iproute2 docker-cli

WORKDIR /app
COPY package.json ./
RUN npm install --production
COPY server.js index.html ./

EXPOSE 8787
CMD ["npm", "start"]
