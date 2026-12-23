// Copyright (c) 2017 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0
//

package vcmock

import (
	"context"
	"io"
	"syscall"

	"github.com/kata-containers/kata-containers/src/runtime/pkg/device/api"
	"github.com/kata-containers/kata-containers/src/runtime/pkg/device/config"
	vc "github.com/kata-containers/kata-containers/src/runtime/virtcontainers"
	persistapi "github.com/kata-containers/kata-containers/src/runtime/virtcontainers/persist/api"
	pbTypes "github.com/kata-containers/kata-containers/src/runtime/virtcontainers/pkg/agent/protocols"
	"github.com/kata-containers/kata-containers/src/runtime/virtcontainers/types"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"github.com/sirupsen/logrus"
)

// Sandbox is a fake Sandbox type used for testing
// nolint: govet
type Sandbox struct {
	MockID          string
	MockURL         string
	MockAnnotations map[string]string
	MockContainers  []*Container
	MockNetNs       string

	// MockInternalID lets a test simulate a sandbox created as a migration
	// destination: ContainerdID()/ID() return MockID, InternalID() returns
	// this. Empty means a fresh sandbox — InternalID() == ID().
	MockInternalID string

	// AgentUnreachableVal records the last SetAgentUnreachable value so
	// tests can assert saved/migrated teardown wiring.
	AgentUnreachableVal bool

	// AgentSavedVal records whether MarkAgentSaved was called so tests can
	// assert saved (hibernation) teardown wiring.
	AgentSavedVal bool

	// functions for mocks
	AnnotationsFunc          func(key string) (string, error)
	SetAnnotationsFunc       func(annotations map[string]string) error
	GetAnnotationsFunc       func() map[string]string
	GetNetNsFunc             func() string
	GetAllContainersFunc     func() []vc.VCContainer
	GetContainerFunc         func(containerID string) vc.VCContainer
	ReleaseFunc              func() error
	StartFunc                func() error
	StopFunc                 func(force bool) error
	PauseFunc                func() error
	ResumeFunc               func() error
	DeleteFunc               func() error
	CreateContainerFunc      func(conf vc.ContainerConfig) (vc.VCContainer, error)
	DeleteContainerFunc      func(contID string) (vc.VCContainer, error)
	StartContainerFunc       func(contID string) (vc.VCContainer, error)
	StopContainerFunc        func(contID string, force bool) (vc.VCContainer, error)
	KillContainerFunc        func(contID string, signal syscall.Signal, all bool) error
	StatusContainerFunc      func(contID string) (vc.ContainerStatus, error)
	StatsContainerFunc       func(contID string) (vc.ContainerStats, error)
	PauseContainerFunc       func(contID string) error
	ResumeContainerFunc      func(contID string) error
	StatusFunc               func() vc.SandboxStatus
	EnterContainerFunc       func(containerID string, cmd types.Cmd) (vc.VCContainer, *vc.Process, error)
	MonitorFunc              func() (chan error, error)
	UpdateContainerFunc      func(containerID string, resources specs.LinuxResources) error
	WaitProcessFunc          func(containerID, processID string) (int32, error)
	SignalProcessFunc        func(containerID, processID string, signal syscall.Signal, all bool) error
	WinsizeProcessFunc       func(containerID, processID string, height, width uint32) error
	IOStreamFunc             func(containerID, processID string) (io.WriteCloser, io.Reader, io.Reader, error)
	AddDeviceFunc            func(info config.DeviceInfo) (api.Device, error)
	AddInterfaceFunc         func(inf *pbTypes.Interface) (*pbTypes.Interface, error)
	RemoveInterfaceFunc      func(inf *pbTypes.Interface) (*pbTypes.Interface, error)
	ListInterfacesFunc       func() ([]*pbTypes.Interface, error)
	UpdateRoutesFunc         func(routes []*pbTypes.Route) ([]*pbTypes.Route, error)
	ListRoutesFunc           func() ([]*pbTypes.Route, error)
	UpdateRuntimeMetricsFunc func() error
	GetAgentMetricsFunc      func(context.Context) (string, error)
	StatsFunc                func() (vc.SandboxStats, error)
	GetAgentURLFunc          func() (string, error)

	MigrateOutFunc                 func(uri string, opts vc.MigrateOptions) error
	MigrateIncomingFunc            func(uri string, opts vc.MigrateOptions) error
	MockHypervisorUUID             string
	GetMigrationStatusFunc         func() (vc.MigrationStatus, error)
	GetVMRunStateFunc              func() (string, error)
	CancelMigrationFunc            func() error
	MigrationContinueFunc          func(state string) error
	GetHotpluggedMemoryDevicesFunc func() ([]vc.MemoryDevice, error)
	HotplugMemoryDevicesFunc       func(devices []vc.MemoryDevice) error
	GetHotpluggedVCPUCountFunc     func() (uint32, error)
	HotplugVCPUsFunc               func(count uint32) error
	DumpStateFunc                  func() (persistapi.SandboxState, error)
	PauseVMFunc                    func() error
	ResumeVMFunc                   func() error
	FreezeWorkloadFunc             func() error
	ThawWorkloadFunc               func() error
	ThawWorkloadCtxFunc            func(ctx context.Context) error
	MockWorkloadFrozen             bool
	CheckAgentFunc                 func() error
	SyncGuestClockFunc             func() error
	AgentReachableFunc             func() bool
	PairAgentAfterMigrationFunc    func() error
	PushDestIPsToGuestAgentFunc    func() error

	// MockMigrationSourceContainers is the most recent mapping
	// handed to SetMigrationSourceContainers, so tests can assert
	// the shim forwarded the topology payload to the sandbox
	// without injecting a custom func.
	MockMigrationSourceContainers    map[string]string
	SetMigrationSourceContainersFunc func(map[string]string)

	// MockMigrationSourceMounts is the most recent map handed to
	// SetMigrationSourceMounts. Mirror of MockMigrationSourceContainers
	// for the OCI-bind-mount payload that travels alongside.
	MockMigrationSourceMounts    map[string][]vc.MigrationSourceMount
	SetMigrationSourceMountsFunc func(map[string][]vc.MigrationSourceMount)

	ShareDeferredWorkloadRootfsFunc func(ctx context.Context) (int, int)
	BindMigrationSourceMountsFunc   func(ctx context.Context) (int, int)
}

// Container is a fake Container type used for testing
// nolint: govet
type Container struct {
	MockID          string
	MockURL         string
	MockToken       string
	MockProcess     vc.Process
	MockPid         int
	MockSandbox     *Sandbox
	MockAnnotations map[string]string

	// MockInternalID lets a test simulate a migration-adopted
	// container: ContainerdID() returns MockID, InternalID()
	// returns this. Empty means "fresh container" — InternalID()
	// == ContainerdID().
	MockInternalID string
}

// VCMock is a type that provides an implementation of the VC interface.
// It is used for testing.
type VCMock struct {
	SetLoggerFunc  func(ctx context.Context, logger *logrus.Entry)
	SetFactoryFunc func(ctx context.Context, factory vc.Factory)

	CreateSandboxFunc    func(ctx context.Context, sandboxConfig vc.SandboxConfig, hookFunc func(context.Context) error) (vc.VCSandbox, error)
	CleanupContainerFunc func(ctx context.Context, sandboxID, containerID string, force bool) error
}
