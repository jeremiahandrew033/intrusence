export function migrateSession(storage: Storage) {
  const token = storage.getItem('ainids_token')
  const user = storage.getItem('ainids_user')
  if (token && user && !(storage.getItem('intrusence_token') && storage.getItem('intrusence_user'))) {
    storage.setItem('intrusence_token', token)
    storage.setItem('intrusence_user', user)
  }
  storage.removeItem('ainids_token')
  storage.removeItem('ainids_user')
}
