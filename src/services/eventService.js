export class EventService {
  constructor(store) {
    this.store = store;
  }

  listEvents(limit = 100, offset = 0) {
    const validLimit = Math.min(Number(limit ?? 100), 1000);
    const validOffset = Number(offset ?? 0);
    const events = this.store.list(validLimit, validOffset);
    const total = this.store.count();
    return { events, total, limit: validLimit, offset: validOffset };
  }

  getEventById(eventId) {
    return this.store.get(eventId);
  }

  getStats() {
    return this.store.getStats ? this.store.getStats() : { total: this.store.count(), anomalies: 0 };
  }
}
