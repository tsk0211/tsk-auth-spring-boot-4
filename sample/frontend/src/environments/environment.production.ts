// Docker / production - relative URLs route through nginx proxy to gateway
export const environment = {
  production: true,
  apiBase: '',  // relative URL routes through nginx proxy to gateway
  appBase: 'http://localhost:4200'
};
