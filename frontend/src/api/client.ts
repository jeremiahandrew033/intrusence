import axios from 'axios';

const client = axios.create({
  baseURL: '/api',
  timeout: 15000,
});

// Response interceptor: on 401, clear local storage and redirect
client.interceptors.response.use(
  (res) => res,
  (err) => {
    if (err.response?.status === 401) {
      localStorage.removeItem('intrusence_token');
      localStorage.removeItem('intrusence_user');
      delete client.defaults.headers.common['Authorization'];
      // Only redirect if not already on login
      if (!window.location.pathname.includes('/login')) {
        window.location.href = '/login';
      }
    }
    return Promise.reject(err);
  }
);

export default client;
