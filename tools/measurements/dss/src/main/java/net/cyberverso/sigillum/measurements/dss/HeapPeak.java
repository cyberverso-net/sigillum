package net.cyberverso.sigillum.measurements.dss;

import com.sun.management.GarbageCollectionNotificationInfo;
import com.sun.management.GcInfo;
import java.lang.management.GarbageCollectorMXBean;
import java.lang.management.ManagementFactory;
import java.lang.management.MemoryPoolMXBean;
import java.lang.management.MemoryType;
import java.lang.management.MemoryUsage;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentSkipListMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Collectors;
import javax.management.ListenerNotFoundException;
import javax.management.Notification;
import javax.management.NotificationEmitter;
import javax.management.NotificationListener;
import javax.management.openmbean.CompositeData;

/**
 * The peak heap use of the JVM over an interval, which the protocol asks for
 * next to the peak memory on a JVM.
 *
 * <p>Heap use only grows between two garbage collections, so its peak is the
 * largest use just before a collection, or the use at the end of the
 * interval. The collectors report the use of each heap pool before each
 * collection, in a notification; the sum over the heap pools is the heap use
 * at that moment.
 *
 * <p>The notifications arrive asynchronously, and a collector keeps the
 * details of its last collection only. Before it reports a peak, the interval
 * therefore waits until it has received the notification of every collection
 * that ended since its start, for at most {@link #NOTIFICATION_WAIT_MILLIS},
 * and fails otherwise.
 */
final class HeapPeak implements AutoCloseable {

    /** The longest wait for the notifications of finished collections. */
    static final long NOTIFICATION_WAIT_MILLIS = 5_000;

    private final AtomicLong peak = new AtomicLong();
    private final Set<String> heapPools;
    private final List<NotificationEmitter> emitters = new ArrayList<>();
    /** The collectors that notify, with the identifier of their last collection before the start. */
    private final Map<String, com.sun.management.GarbageCollectorMXBean> collectors = new HashMap<>();
    private final Map<String, Long> startIds = new HashMap<>();
    /** For each collector, the heap use before each notified collection, by identifier. */
    private final Map<String, ConcurrentSkipListMap<Long, Long>> notified = new ConcurrentHashMap<>();
    private final NotificationListener listener = this::collected;

    private HeapPeak() {
        heapPools = ManagementFactory.getMemoryPoolMXBeans().stream()
                .filter(pool -> pool.getType() == MemoryType.HEAP).map(MemoryPoolMXBean::getName)
                .collect(Collectors.toUnmodifiableSet());
    }

    /**
     * Starts an interval, with the heap use of now as its first value.
     *
     * @return the interval, to be closed at its end
     */
    static HeapPeak start() {
        HeapPeak heapPeak = new HeapPeak();
        List<GarbageCollectorMXBean> beans = ManagementFactory.getGarbageCollectorMXBeans();
        // The listeners come first, so that no collection after the start goes
        // unnotified. A collection is identified by the number of collections
        // of its collector, so a notification of one that ended before the
        // start, even if it arrives later, is left out by its identifier.
        for (GarbageCollectorMXBean bean : beans) {
            if (bean instanceof com.sun.management.GarbageCollectorMXBean details
                    && bean instanceof NotificationEmitter emitter) {
                heapPeak.notified.put(details.getName(), new ConcurrentSkipListMap<>());
                emitter.addNotificationListener(heapPeak.listener, null, null);
                heapPeak.emitters.add(emitter);
                heapPeak.collectors.put(details.getName(), details);
            }
        }
        for (com.sun.management.GarbageCollectorMXBean details : heapPeak.collectors.values()) {
            heapPeak.startIds.put(details.getName(), details.getCollectionCount());
        }
        heapPeak.peak.accumulateAndGet(heapUsed(), Math::max);
        return heapPeak;
    }

    /**
     * Returns the heap in use now.
     *
     * @return the bytes in use in the heap
     */
    static long heapUsed() {
        return ManagementFactory.getMemoryMXBean().getHeapMemoryUsage().getUsed();
    }

    /**
     * Returns the peak heap use since the start, including the use of now.
     *
     * @return the peak, in bytes
     * @throws IllegalStateException if the notification of a finished collection does not arrive in time
     */
    long peakBytes() {
        awaitNotifications();
        for (Map.Entry<String, ConcurrentSkipListMap<Long, Long>> collector : notified.entrySet()) {
            for (long before : collector.getValue().tailMap(startIds.get(collector.getKey()), false).values()) {
                peak.accumulateAndGet(before, Math::max);
            }
        }
        return peak.accumulateAndGet(heapUsed(), Math::max);
    }

    /** Waits until every collection that ended since the start has been notified. */
    private void awaitNotifications() {
        long deadline = System.nanoTime() + NOTIFICATION_WAIT_MILLIS * 1_000_000;
        for (Map.Entry<String, com.sun.management.GarbageCollectorMXBean> collector : collectors.entrySet()) {
            ConcurrentSkipListMap<Long, Long> received = notified.get(collector.getKey());
            long first = startIds.get(collector.getKey());
            long last = collector.getValue().getCollectionCount();
            for (long id = first + 1; id <= last; id++) {
                // Boxed once, so that the wait allocates nothing while it spins.
                Long key = id;
                while (!received.containsKey(key)) {
                    if (System.nanoTime() > deadline) {
                        throw new IllegalStateException("the notification of collection " + id + " of "
                                + collector.getKey() + " did not arrive within " + NOTIFICATION_WAIT_MILLIS + " ms");
                    }
                    Thread.onSpinWait();
                    Thread.yield();
                }
            }
        }
    }

    /**
     * The names of the collectors that notify their collections.
     *
     * @return the names
     */
    Set<String> collectors() {
        return Set.copyOf(collectors.keySet());
    }

    /**
     * The identifier of the last collection of a collector before the start.
     *
     * @param collector the name of the collector
     * @return the identifier, 0 if it had not collected
     */
    long startId(String collector) {
        return startIds.get(collector);
    }

    /**
     * Records a notified collection.
     *
     * @param collector the name of the collector
     * @param id the identifier of the collection
     * @param heapBefore the heap use before the collection, in bytes
     */
    void notified(String collector, long id, long heapBefore) {
        ConcurrentSkipListMap<Long, Long> received = notified.get(collector);
        if (received != null) {
            received.merge(id, heapBefore, Math::max);
        }
    }

    private void collected(Notification notification, Object handback) {
        if (!GarbageCollectionNotificationInfo.GARBAGE_COLLECTION_NOTIFICATION.equals(notification.getType())) {
            return;
        }
        GarbageCollectionNotificationInfo info = GarbageCollectionNotificationInfo
                .from((CompositeData) notification.getUserData());
        notified(info.getGcName(), info.getGcInfo().getId(), heapBefore(info.getGcInfo()));
    }

    private long heapBefore(GcInfo info) {
        long before = 0;
        for (Map.Entry<String, MemoryUsage> pool : info.getMemoryUsageBeforeGc().entrySet()) {
            if (heapPools.contains(pool.getKey())) {
                before += pool.getValue().getUsed();
            }
        }
        return before;
    }

    @Override
    public void close() {
        for (NotificationEmitter emitter : emitters) {
            try {
                emitter.removeNotificationListener(listener);
            } catch (ListenerNotFoundException e) {
                // Already removed.
            }
        }
    }
}
