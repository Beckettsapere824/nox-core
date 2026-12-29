//! Fake device leases (T73).
//!
//! A device — camera, microphone, GPU — is leased, not opened. A lease has an
//! owner, an expiry, and exclusive access unless the device declares sharing.
//! Three properties:
//!
//! 1. **An expired lease is not usable.** The check is against the current time
//!    on every call, not at acquisition time, so a long-running holder cannot
//!    keep a device past its expiry by never re-checking.
//! 2. **Revocation is immediate.** Revoking a lease makes the next call fail,
//!    including a call already in flight at the next use.
//! 3. **A device that may see private data refuses a caller that has not been
//!    granted that label.** A camera lease does not imply permission to send
//!    frames to a cloud model.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    Camera,
    Microphone,
    Gpu,
}

impl DeviceKind {
    /// Devices whose output is private by default.
    pub fn is_private(self) -> bool {
        matches!(self, DeviceKind::Camera | DeviceKind::Microphone)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            DeviceKind::Camera => "camera",
            DeviceKind::Microphone => "microphone",
            DeviceKind::Gpu => "gpu",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Lease {
    pub lease_id: String,
    pub device: DeviceKind,
    pub holder_instance: String,
    pub granted_at: u64,
    pub expires_at: u64,
    pub exclusive: bool,
    pub revoked: bool,
}

impl Lease {
    pub fn is_live(&self, now: u64) -> bool {
        !self.revoked && now < self.expires_at
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LeaseError {
    /// The device is already leased exclusively to someone else.
    Busy {
        device: DeviceKind,
        holder: String,
    },
    UnknownLease(String),
    /// The lease exists but is expired.
    Expired {
        lease_id: String,
        expires_at: u64,
        now: u64,
    },
    /// The lease exists but was revoked.
    Revoked(String),
    /// The caller is not the lease holder.
    NotHolder { lease_id: String, caller: String },
    /// A private device's data may not go to a cloud consumer.
    PrivateDataToCloud { device: DeviceKind },
    UnknownDevice(String),
}

/// A fake device. It has no real hardware; it records who holds it.
#[derive(Clone, Debug)]
struct Device {
    kind: DeviceKind,
    exclusive: bool,
}

/// The device table and the leases over it.
#[derive(Clone, Debug, Default)]
pub struct DeviceTable {
    devices: BTreeMap<String, Device>,
    leases: BTreeMap<String, Lease>,
    next_lease: u64,
}

impl DeviceTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a fake device under a name, e.g. `cam0`.
    pub fn register(&mut self, name: &str, kind: DeviceKind, exclusive: bool) {
        self.devices.insert(
            name.to_string(),
            Device {
                kind,
                exclusive,
            },
        );
    }

    /// Acquire a lease. An exclusive device with a live lease is busy.
    pub fn acquire(
        &mut self,
        device_name: &str,
        holder: &str,
        now: u64,
        ttl: u64,
    ) -> Result<Lease, LeaseError> {
        let device = self
            .devices
            .get(device_name)
            .ok_or_else(|| LeaseError::UnknownDevice(device_name.to_string()))?
            .clone();

        if device.exclusive {
            if let Some(live) = self
                .leases
                .values()
                .find(|l| l.device == device.kind && l.is_live(now) && l.exclusive)
            {
                return Err(LeaseError::Busy {
                    device: device.kind,
                    holder: live.holder_instance.clone(),
                });
            }
        }

        self.next_lease += 1;
        let lease = Lease {
            lease_id: format!("lease-{:016x}", self.next_lease),
            device: device.kind,
            holder_instance: holder.to_string(),
            granted_at: now,
            expires_at: now + ttl,
            exclusive: device.exclusive,
            revoked: false,
        };
        self.leases.insert(lease.lease_id.clone(), lease.clone());
        Ok(lease)
    }

    pub fn lease(&self, lease_id: &str) -> Option<&Lease> {
        self.leases.get(lease_id)
    }

    pub fn revoke(&mut self, lease_id: &str) -> bool {
        match self.leases.get_mut(lease_id) {
            Some(lease) => {
                lease.revoked = true;
                true
            }
            None => false,
        }
    }

    /// Use a device through a lease. The checks run on every use.
    pub fn use_device(
        &self,
        lease_id: &str,
        caller: &str,
        now: u64,
        to_cloud: bool,
    ) -> Result<&Lease, LeaseError> {
        let lease = self
            .leases
            .get(lease_id)
            .ok_or_else(|| LeaseError::UnknownLease(lease_id.to_string()))?;
        if lease.revoked {
            return Err(LeaseError::Revoked(lease_id.to_string()));
        }
        if now >= lease.expires_at {
            return Err(LeaseError::Expired {
                lease_id: lease_id.to_string(),
                expires_at: lease.expires_at,
                now,
            });
        }
        if lease.holder_instance != caller {
            return Err(LeaseError::NotHolder {
                lease_id: lease_id.to_string(),
                caller: caller.to_string(),
            });
        }
        if to_cloud && lease.device.is_private() {
            return Err(LeaseError::PrivateDataToCloud {
                device: lease.device,
            });
        }
        Ok(lease)
    }

    pub fn live_leases(&self, now: u64) -> Vec<&Lease> {
        self.leases.values().filter(|l| l.is_live(now)).collect()
    }
}
