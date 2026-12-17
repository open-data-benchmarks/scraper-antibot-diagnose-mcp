FROM node:22-alpine

WORKDIR /app
COPY package.json LICENSE SECURITY.md README.md glama.json ./
COPY bin ./bin
COPY src ./src

USER node
ENTRYPOINT ["node", "bin/scraper-antibot-diagnose-mcp.js", "mcp"]
