import axios from 'axios';
const client = axios.create({ baseURL: '/api', timeout: 15000, withCredentials: true });
client.interceptors.request.use(config => {
  if (!['get','head','options'].includes((config.method ?? 'get').toLowerCase())) {
    config.headers.set('X-Intrusence-CSRF', '1');
  }
  return config;
});
client.interceptors.response.use(res => res, err => {
  if (err.response?.status === 401 && !window.location.pathname.includes('/login')) {
    window.location.href = '/login';
  }
  return Promise.reject(err);
});
export default client;
