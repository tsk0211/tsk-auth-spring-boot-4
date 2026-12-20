// Local dev - relative URLs route through dev server proxy
export const environment = {
  production: false,
  apiBase: '',  // relative URL routes through dev-server proxy / nginx to gateway
  appBase: 'http://localhost:4200'
};
