//! Privacy-safe GPU selection, device-loss, and software-fallback accounting.
use meari_native::infrastructure::window::{
    WindowBackend, WindowRendererChoice, WindowRendererStatus,
};
use serde::Serialize;

const MAX_TRANSITIONS: usize = 32;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterClass {
    HardwareDiscrete,
    HardwareIntegrated,
    Virtual,
    Software,
    CpuFallback,
    #[default]
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FallbackReason {
    WindowGpuFeatureDisabled,
    SurfaceInitFailed,
    AdapterInitFailed,
    SoftwareAdapterRejected,
    DeviceInitFailed,
    UnsupportedSurfaceConfig,
    VelloInitFailed,
    DeviceLost,
    SurfaceLost,
    PollFailed,
    ValidationError,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RendererTransition {
    pub sequence: usize,
    pub selected_backend: Option<&'static str>,
    pub adapter_class: AdapterClass,
    pub software_fallback: bool,
    pub device_lost: bool,
    pub fallback_reason: Option<FallbackReason>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RendererAccounting {
    pub requested_mode: &'static str,
    pub native_gpu_feature_enabled: bool,
    pub active_backend: Option<&'static str>,
    pub adapter_class: AdapterClass,
    pub hardware_qualified: bool,
    pub gpu_ever_active: bool,
    pub software_fallback_observed: bool,
    pub device_lost_observed: bool,
    pub device_loss_fallback_verified: bool,
    pub device_loss_unrecovered_in_place: bool,
    pub fallback_reason: Option<FallbackReason>,
    pub presentation_error_count: usize,
    pub transitions: Vec<RendererTransition>,
}

pub fn default_renderer_choice(native_gpu_enabled: bool) -> WindowRendererChoice {
    if native_gpu_enabled {
        WindowRendererChoice::Auto
    } else {
        WindowRendererChoice::Cpu
    }
}

pub fn parse_renderer_choice(
    raw: &str,
    native_gpu_enabled: bool,
) -> Result<WindowRendererChoice, &'static str> {
    match raw {
        "cpu" => Ok(WindowRendererChoice::Cpu),
        "auto" => Ok(WindowRendererChoice::Auto),
        "gpu" if native_gpu_enabled => Ok(WindowRendererChoice::Gpu),
        "gpu" => Err("GPU required mode requires feature native-gpu"),
        _ => Err("invalid --native-renderer value (expected auto|gpu|cpu)"),
    }
}

pub fn choice_label(choice: WindowRendererChoice) -> &'static str {
    match choice {
        WindowRendererChoice::Cpu => "cpu",
        WindowRendererChoice::Auto => "auto",
        WindowRendererChoice::Gpu => "gpu",
        WindowRendererChoice::GpuAllowSoftware => "gpu_allow_software",
    }
}

/// Extract adapter class from Meari's formatted status without retaining raw
/// adapter names, driver strings, or device IDs.
pub fn classify_adapter(
    selected: Option<WindowBackend>,
    adapter: Option<&str>,
    software_fallback: bool,
) -> (AdapterClass, Option<FallbackReason>) {
    if let Some(text) = adapter {
        if let Some(reason) = text
            .strip_prefix("CPU fallback (")
            .and_then(|rest| rest.strip_suffix(')'))
        {
            return (
                AdapterClass::CpuFallback,
                Some(classify_init_reason(reason)),
            );
        }
        if let Some(meta_start) = text.rfind(" (")
            && text.ends_with(')')
        {
            let meta = &text[meta_start + 2..text.len() - 1];
            let device_type = meta.split(',').next().map(str::trim).unwrap_or("");
            return match device_type {
                "DiscreteGpu" => (
                    if software_fallback {
                        AdapterClass::Software
                    } else {
                        AdapterClass::HardwareDiscrete
                    },
                    None,
                ),
                "IntegratedGpu" => (
                    if software_fallback {
                        AdapterClass::Software
                    } else {
                        AdapterClass::HardwareIntegrated
                    },
                    None,
                ),
                "VirtualGpu" => (AdapterClass::Virtual, None),
                "Cpu" => (AdapterClass::Software, None),
                _ => (AdapterClass::Unknown, None),
            };
        }
    }
    if software_fallback {
        return (AdapterClass::Software, None);
    }
    match selected {
        Some(WindowBackend::VelloCpu) => (AdapterClass::CpuFallback, None),
        _ => (AdapterClass::Unknown, None),
    }
}

fn classify_init_reason(reason: &str) -> FallbackReason {
    if reason.contains("window-gpu disabled") {
        FallbackReason::WindowGpuFeatureDisabled
    } else if reason.starts_with("GPU surface init:") {
        FallbackReason::SurfaceInitFailed
    } else if reason.starts_with("GPU adapter init:") {
        FallbackReason::AdapterInitFailed
    } else if reason.starts_with("GPU hardware required; software adapter rejected") {
        FallbackReason::SoftwareAdapterRejected
    } else if reason.starts_with("GPU device init:") {
        FallbackReason::DeviceInitFailed
    } else if reason.contains("no compatible configuration") {
        FallbackReason::UnsupportedSurfaceConfig
    } else if reason.starts_with("Vello GPU init:") {
        FallbackReason::VelloInitFailed
    } else {
        classify_runtime_error(reason)
    }
}

pub fn classify_runtime_error(error: &str) -> FallbackReason {
    if error.contains("GPU device lost:") {
        FallbackReason::DeviceLost
    } else if error.contains("GPU surface lost") {
        FallbackReason::SurfaceLost
    } else if error.contains("GPU poll:") {
        FallbackReason::PollFailed
    } else if error.contains("GPU validation")
        || error.contains("GPU surface validation")
        || error.contains("GPU raster submission:")
    {
        FallbackReason::ValidationError
    } else {
        FallbackReason::Unknown
    }
}

fn backend_label(selected: Option<WindowBackend>) -> Option<&'static str> {
    selected.map(|backend| match backend {
        WindowBackend::VelloCpu => "VelloCpu",
        WindowBackend::VelloGpu => "VelloGpu",
    })
}

impl RendererAccounting {
    pub fn new(choice: WindowRendererChoice, native_gpu_feature_enabled: bool) -> Self {
        Self {
            requested_mode: choice_label(choice),
            native_gpu_feature_enabled,
            active_backend: None,
            adapter_class: AdapterClass::Unknown,
            hardware_qualified: false,
            gpu_ever_active: false,
            software_fallback_observed: false,
            device_lost_observed: false,
            device_loss_fallback_verified: false,
            device_loss_unrecovered_in_place: false,
            fallback_reason: None,
            presentation_error_count: 0,
            transitions: Vec::new(),
        }
    }

    pub fn observe(
        &mut self,
        status: Option<&WindowRendererStatus>,
        presentation_errors: &[String],
    ) {
        self.presentation_error_count = presentation_errors.len();
        let runtime_error = status
            .and_then(|s| s.error.as_deref())
            .or_else(|| presentation_errors.last().map(String::as_str))
            .map(classify_runtime_error);
        if matches!(
            runtime_error,
            Some(
                FallbackReason::DeviceLost
                    | FallbackReason::SurfaceLost
                    | FallbackReason::PollFailed
                    | FallbackReason::ValidationError
            )
        ) {
            self.device_lost_observed = true;
            self.fallback_reason = runtime_error;
        }

        let Some(status) = status else {
            self.hardware_qualified = false;
            return;
        };

        let active_backend = backend_label(status.selected);
        let (adapter_class, init_reason) = classify_adapter(
            status.selected,
            status.adapter.as_deref(),
            status.software_fallback,
        );
        if let Some(reason) = init_reason {
            self.fallback_reason.get_or_insert(reason);
        } else if let Some(reason) = runtime_error {
            self.fallback_reason = Some(reason);
        }

        if status.selected == Some(WindowBackend::VelloGpu) {
            self.gpu_ever_active = true;
        }

        let is_auto = self.requested_mode == "auto";
        let fallback_to_cpu = status.selected == Some(WindowBackend::VelloCpu)
            && (is_auto || adapter_class == AdapterClass::CpuFallback || self.gpu_ever_active);
        if status.software_fallback || fallback_to_cpu {
            self.software_fallback_observed = true;
        }

        if self.device_lost_observed {
            if status.selected == Some(WindowBackend::VelloCpu) && status.error.is_none() {
                self.device_loss_fallback_verified = true;
                self.device_loss_unrecovered_in_place = false;
            } else if status.selected == Some(WindowBackend::VelloGpu) || status.error.is_some() {
                self.device_loss_unrecovered_in_place = true;
            }
        }

        self.active_backend = active_backend;
        self.adapter_class = adapter_class;
        self.hardware_qualified = status.selected == Some(WindowBackend::VelloGpu)
            && !status.software_fallback
            && matches!(
                adapter_class,
                AdapterClass::HardwareDiscrete | AdapterClass::HardwareIntegrated
            )
            && !self.device_lost_observed
            && status.error.is_none();

        let next = RendererTransition {
            sequence: self.transitions.len() + 1,
            selected_backend: self.active_backend,
            adapter_class: self.adapter_class,
            software_fallback: self.software_fallback_observed,
            device_lost: self.device_lost_observed,
            fallback_reason: self.fallback_reason,
        };
        let changed = self.transitions.last().is_none_or(|prev| {
            prev.selected_backend != next.selected_backend
                || prev.adapter_class != next.adapter_class
                || prev.software_fallback != next.software_fallback
                || prev.device_lost != next.device_lost
                || prev.fallback_reason != next.fallback_reason
        });
        if changed && self.transitions.len() < MAX_TRANSITIONS {
            self.transitions.push(next);
        }
    }

    /// Required `gpu` mode refuses software, virtual/unknown adapters, or device errors.
    pub fn required_gpu_violated(&self) -> bool {
        if self.requested_mode != "gpu" {
            return false;
        }
        if self.device_lost_observed || self.software_fallback_observed {
            return true;
        }
        self.active_backend.is_some() && !self.hardware_qualified
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renderer_choice_defaults_and_rejects_required_gpu_when_feature_disabled() {
        assert_eq!(default_renderer_choice(false), WindowRendererChoice::Cpu);
        assert_eq!(default_renderer_choice(true), WindowRendererChoice::Auto);
        assert_eq!(
            parse_renderer_choice("cpu", false).unwrap(),
            WindowRendererChoice::Cpu
        );
        assert_eq!(
            parse_renderer_choice("auto", false).unwrap(),
            WindowRendererChoice::Auto
        );
        assert!(parse_renderer_choice("gpu", false).is_err());
        assert_eq!(
            parse_renderer_choice("gpu", true).unwrap(),
            WindowRendererChoice::Gpu
        );
        assert!(parse_renderer_choice("vulkan", true).is_err());
    }

    #[test]
    fn virtual_and_software_adapters_never_satisfy_hardware_qualification() {
        for (adapter, software_flag, expected_class) in [
            (
                "Mock Adapter (VirtualGpu, Dx12)",
                false,
                AdapterClass::Virtual,
            ),
            (
                "Microsoft Basic Render Driver (Cpu, Dx12)",
                true,
                AdapterClass::Software,
            ),
            (
                "Unknown Vendor (Other, Vulkan)",
                false,
                AdapterClass::Unknown,
            ),
        ] {
            let mut acct = RendererAccounting::new(WindowRendererChoice::Gpu, true);
            let status = WindowRendererStatus {
                selected: Some(WindowBackend::VelloGpu),
                software_fallback: software_flag,
                adapter: Some(adapter.into()),
                error: None,
            };
            acct.observe(Some(&status), &[]);
            assert!(!acct.hardware_qualified);
            assert_eq!(acct.adapter_class, expected_class);
            assert!(acct.required_gpu_violated());
            let json = serde_json::to_string(&acct).unwrap();
            assert!(!json.contains("Mock Adapter"));
            assert!(!json.contains("Microsoft Basic"));
        }
    }

    #[test]
    fn gpu_device_loss_records_latched_or_verified_software_fallback_honestly() {
        let mut acct = RendererAccounting::new(WindowRendererChoice::Auto, true);
        let hardware = WindowRendererStatus {
            selected: Some(WindowBackend::VelloGpu),
            software_fallback: false,
            adapter: Some("Secret GPU Model 9000 (DiscreteGpu, Dx12)".into()),
            error: None,
        };
        acct.observe(Some(&hardware), &[]);
        assert!(acct.hardware_qualified);
        assert!(acct.gpu_ever_active);
        assert!(!acct.software_fallback_observed);

        // Device loss while still on Backend::Gpu leaves error latched and unrecovered.
        let lost = WindowRendererStatus {
            selected: Some(WindowBackend::VelloGpu),
            software_fallback: false,
            adapter: Some("Secret GPU Model 9000 (DiscreteGpu, Dx12)".into()),
            error: Some("GPU device lost: Removed".into()),
        };
        acct.observe(Some(&lost), &["GPU device lost: Removed".into()]);
        assert!(!acct.hardware_qualified);
        assert!(acct.device_lost_observed);
        assert!(acct.device_loss_unrecovered_in_place);
        assert!(!acct.device_loss_fallback_verified);
        assert_eq!(acct.fallback_reason, Some(FallbackReason::DeviceLost));

        // If surface/renderer subsequently resumes on VelloCpu, fallback is verified.
        let recovered = WindowRendererStatus {
            selected: Some(WindowBackend::VelloCpu),
            software_fallback: false,
            adapter: Some("CPU fallback (GPU device lost: Removed)".into()),
            error: None,
        };
        acct.observe(Some(&recovered), &["GPU device lost: Removed".into()]);
        assert!(!acct.hardware_qualified);
        assert!(acct.software_fallback_observed);
        assert!(acct.device_loss_fallback_verified);
        assert!(!acct.device_loss_unrecovered_in_place);
        assert_eq!(acct.transitions.len(), 3);

        // Raw adapter name and error text never leak into serialized accounting.
        let json = serde_json::to_string(&acct).unwrap();
        assert!(!json.contains("Secret GPU Model 9000"));
        assert!(!json.contains("Removed"));
    }

    #[test]
    fn auto_init_fallback_accounts_for_disabled_feature_or_missing_adapter() {
        let mut acct = RendererAccounting::new(WindowRendererChoice::Auto, false);
        let status = WindowRendererStatus {
            selected: Some(WindowBackend::VelloCpu),
            software_fallback: false,
            adapter: Some("CPU fallback (window-gpu disabled)".into()),
            error: None,
        };
        acct.observe(Some(&status), &[]);
        assert_eq!(acct.active_backend, Some("VelloCpu"));
        assert_eq!(acct.adapter_class, AdapterClass::CpuFallback);
        assert!(acct.software_fallback_observed);
        assert!(!acct.hardware_qualified);
        assert_eq!(
            acct.fallback_reason,
            Some(FallbackReason::WindowGpuFeatureDisabled)
        );
    }
}
