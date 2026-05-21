use std::{
    collections::{HashMap, VecDeque},
    net::Ipv6Addr,
    time::{Duration, SystemTime},
};

use crate::firewall::PacketConnData;

const TIMER_WHEEL_BUCKETS: usize = 15;
const TIMER_WHEEL_BUCKET_UNIT: Duration = Duration::from_secs(60);

struct TimerWheelBucket {
    expires_at: SystemTime,
    entries: Vec<(Ipv6Addr, PacketConnData)>,
}

pub struct Conntrack {
    conns: HashMap<(Ipv6Addr, PacketConnData), SystemTime>,
    timer_wheel: VecDeque<TimerWheelBucket>,
}

impl Conntrack {
    pub fn new() -> Conntrack {
        let mut timer_wheel = VecDeque::new();
        for i in 0..TIMER_WHEEL_BUCKETS {
            timer_wheel.push_back(TimerWheelBucket {
                expires_at: SystemTime::now() + i as u32 * TIMER_WHEEL_BUCKET_UNIT,
                entries: Vec::new(),
            });
        }
        Conntrack {
            conns: HashMap::new(),
            timer_wheel,
        }
    }

    pub fn insert_outgoing(&mut self, dst_ip: Ipv6Addr, conn_data: PacketConnData) {
        let previous = self.conns.insert((dst_ip, conn_data), SystemTime::now());
        if previous.is_none() {
            // was not there before, add a timer
            self.timer_wheel
                .back_mut()
                .unwrap()
                .entries
                .push((dst_ip, conn_data));
        }
    }

    pub fn is_allowed(&self, src_ip: Ipv6Addr, conn_data: PacketConnData) -> bool {
        // swap the ports here, because the destination port now
        // is the source port in the packet we sent
        self.conns.contains_key(&(src_ip, conn_data.swap()))
    }

    pub fn get_timeout(&self) -> SystemTime {
        self.timer_wheel.front().unwrap().expires_at
    }

    /// Check if any conntrack entries expired, and remove them from the table.
    pub fn handle_timeout(&mut self) {
        if self.timer_wheel.front().unwrap().expires_at < SystemTime::now() {
            // not yet expired
            return;
        }
        // process the batch of potentially expired entries
        let batch = self.timer_wheel.pop_front().unwrap();
        // add a new bucket at the back
        let last_bucket = self.timer_wheel.back().unwrap();
        self.timer_wheel.push_back(TimerWheelBucket {
            expires_at: last_bucket.expires_at + TIMER_WHEEL_BUCKET_UNIT,
            entries: Vec::new(),
        });
        let now = SystemTime::now();
        for entry in batch.entries {
            let last_seen_at = self.conns.get(&entry).unwrap();
            let since_last_seen = now.duration_since(*last_seen_at).unwrap();
            let since_last_seen_units = since_last_seen
                .div_duration_f32(TIMER_WHEEL_BUCKET_UNIT)
                .floor() as usize;
            if since_last_seen_units >= TIMER_WHEEL_BUCKETS {
                // actually expired
                self.conns.remove(&entry);
            } else {
                // not expired, add back into correct bucket
                self.timer_wheel[TIMER_WHEEL_BUCKETS - since_last_seen_units - 1]
                    .entries
                    .push(entry);
            }
        }
    }
}
