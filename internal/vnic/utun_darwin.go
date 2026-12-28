//go:build darwin

package vnic

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"

	"golang.org/x/sys/unix"

	"v6_4each/internal/core"
	"v6_4each/internal/obs"
)

const (
	sysprotoControl = 2 // SYSPROTO_CONTROL
	utunOptIfName   = 2 // UTUN_OPT_IFNAME
	utunControlName = "com.apple.net.utun_control"
)

// utunHeaderLen is the 4-byte protocol-family prefix on every utun datagram.
// The kernel ABI stores that family in network byte order (ntohl on input, htonl on output).
const utunHeaderLen = 4

var errUtunClosed = errors.New("utun closed")

var _ core.VirtualNIC = (*UtunNIC)(nil)

// UtunNIC is a Darwin utun virtual NIC. The engine still reads and writes raw IPv4;
// the 4-byte address-family header stays inside this adapter.
type UtunNIC struct {
	hub *obs.Hub
	log *slog.Logger

	mu     sync.RWMutex
	fd     int
	info   core.NICInfo
	routes []utunRoute
	closed bool
}

type utunRoute struct {
	kind string // "-net" or "-host"
	dest string
}

// NewUtunNIC creates a Darwin utun virtual NIC controller.
func NewUtunNIC(hub *obs.Hub) *UtunNIC {
	return &UtunNIC{
		hub: hub,
		log: hub.Component("vnic.utun"),
		fd:  -1,
	}
}

// Open creates a kernel utun, assigns localPrefix, and installs the subnet route.
// alias is the name the engine asked for (typically "v6lan"); the kernel name utunN is what gets configured.
func (u *UtunNIC) Open(_ context.Context, alias string, localPrefix netip.Prefix, mtu int, metric int) error {
	if os.Geteuid() != 0 {
		return utunAccessDenied(nil)
	}
	if !localPrefix.IsValid() || !localPrefix.Addr().Is4() {
		return fmt.Errorf("utun 只支持 IPv4 前缀，收到 %s", localPrefix)
	}
	if mtu < 576 {
		mtu = 1500
	}

	fd, ifname, err := openUtun()
	if err != nil {
		return err
	}

	var routes []utunRoute
	abort := func(cause error) error {
		u.deleteRoutes(ifname, routes)
		_ = unix.Close(fd)
		return cause
	}

	if err := ifconfigUtun(ifname, localPrefix, mtu); err != nil {
		return abort(err)
	}

	dest := localPrefix.Masked().String()
	if err := addUtunRoute(u.log, ifname, "-net", dest, true, &routes); err != nil {
		return abort(err)
	}
	for _, host := range []string{"10.66.255.255", "255.255.255.255", "224.0.2.60"} {
		_ = addUtunRoute(u.log, ifname, "-host", host, false, &routes)
	}

	u.mu.Lock()
	u.fd = fd
	u.closed = false
	u.routes = routes
	u.info = core.NICInfo{
		Alias:  ifname,
		Prefix: localPrefix,
		MTU:    mtu,
		Metric: metric,
		Mocked: false,
	}
	u.mu.Unlock()

	u.log.Info("utun adapter started", "alias", alias, "ifname", ifname, "prefix", localPrefix.String(), "mtu", mtu, "metric", metric)
	return nil
}

// ReadPacket blocks until one raw IPv4 packet is available. The 4-byte family header is removed.
func (u *UtunNIC) ReadPacket(buf []byte) (int, error) {
	frame := make([]byte, len(buf)+utunHeaderLen)
	for {
		fd, ok := u.fdForIO()
		if !ok {
			return 0, errUtunClosed
		}
		n, err := unix.Read(fd, frame)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if !u.fdAlive() {
				return 0, errUtunClosed
			}
			return 0, err
		}
		if n < utunHeaderLen {
			continue
		}
		family := binary.BigEndian.Uint32(frame[:utunHeaderLen])
		if family != uint32(unix.AF_INET) {
			continue
		}
		return copy(buf, frame[utunHeaderLen:n]), nil
	}
}

// WritePacket sends one raw IPv4 packet. A network-order AF_INET header is prepended for utun.
func (u *UtunNIC) WritePacket(pkt []byte) error {
	fd, ok := u.fdForIO()
	if !ok {
		return errUtunClosed
	}
	frame := make([]byte, utunHeaderLen+len(pkt))
	binary.BigEndian.PutUint32(frame[:utunHeaderLen], uint32(unix.AF_INET))
	copy(frame[utunHeaderLen:], pkt)
	n, err := unix.Write(fd, frame)
	if err != nil {
		if !u.fdAlive() {
			return errUtunClosed
		}
		return err
	}
	if n != len(frame) {
		return fmt.Errorf("写入 utun 不完整: %d/%d", n, len(frame))
	}
	return nil
}

// Info returns the active adapter. Alias is the kernel name (utunN), not the requested alias.
func (u *UtunNIC) Info() core.NICInfo {
	u.mu.RLock()
	defer u.mu.RUnlock()
	return u.info
}

// Close drops the routes this Open added and closes the utun fd, which removes the interface.
func (u *UtunNIC) Close() error {
	u.mu.Lock()
	if u.fd < 0 && u.closed {
		u.mu.Unlock()
		return nil
	}
	u.closed = true
	fd := u.fd
	u.fd = -1
	ifname := u.info.Alias
	routes := u.routes
	u.routes = nil
	u.mu.Unlock()

	u.deleteRoutes(ifname, routes)
	if fd >= 0 {
		if err := unix.Close(fd); err != nil {
			return err
		}
	}
	if ifname != "" {
		u.log.Info("utun adapter closed", "ifname", ifname)
	}
	return nil
}

func (u *UtunNIC) fdForIO() (int, bool) {
	u.mu.RLock()
	defer u.mu.RUnlock()
	if u.closed || u.fd < 0 {
		return -1, false
	}
	return u.fd, true
}

func (u *UtunNIC) fdAlive() bool {
	u.mu.RLock()
	defer u.mu.RUnlock()
	return !u.closed && u.fd >= 0
}

func (u *UtunNIC) deleteRoutes(ifname string, routes []utunRoute) {
	for i := len(routes) - 1; i >= 0; i-- {
		rt := routes[i]
		if err := deleteUtunRoute(ifname, rt); err != nil {
			u.log.Warn("route delete failed", "kind", rt.kind, "dest", rt.dest, "ifname", ifname, "err", err)
		}
	}
}

func openUtun() (int, string, error) {
	fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, sysprotoControl)
	if err != nil {
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
			return -1, "", utunAccessDenied(err)
		}
		return -1, "", fmt.Errorf("创建 utun 控制套接字失败: %w", err)
	}
	unix.CloseOnExec(fd)

	info := unix.CtlInfo{}
	copy(info.Name[:], utunControlName)
	if err := unix.IoctlCtlInfo(fd, &info); err != nil {
		_ = unix.Close(fd)
		return -1, "", fmt.Errorf("查询 utun 控制信息失败: %w", err)
	}

	// Unit 0 asks the kernel to allocate the next utunN (sc_unit N+1 is utunN).
	err = unix.Connect(fd, &unix.SockaddrCtl{ID: info.Id, Unit: 0})
	if err != nil {
		_ = unix.Close(fd)
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
			return -1, "", utunAccessDenied(err)
		}
		return -1, "", fmt.Errorf("连接 utun 失败: %w", err)
	}

	ifname, err := unix.GetsockoptString(fd, sysprotoControl, utunOptIfName)
	if err != nil {
		_ = unix.Close(fd)
		return -1, "", fmt.Errorf("读取 utun 接口名失败: %w", err)
	}
	ifname = strings.TrimSpace(ifname)
	if ifname == "" {
		_ = unix.Close(fd)
		return -1, "", errors.New("读取 utun 接口名失败: 内核没有返回 utunN")
	}
	return fd, ifname, nil
}

func ifconfigUtun(ifname string, prefix netip.Prefix, mtu int) error {
	addr := prefix.Addr().String()
	mask := ipv4Netmask(prefix.Bits())
	out, err := exec.Command(cmdPath("ifconfig"), ifname, "inet", addr, addr, "netmask", mask, "mtu", fmt.Sprintf("%d", mtu), "up").CombinedOutput()
	if err != nil {
		return cmdErr(fmt.Sprintf("配置 utun %s 地址 %s 失败", ifname, prefix), out, err)
	}
	return nil
}

func addUtunRoute(log *slog.Logger, ifname, kind, dest string, required bool, added *[]utunRoute) error {
	out, err := exec.Command(cmdPath("route"), "-n", "add", kind, dest, "-interface", ifname).CombinedOutput()
	msg := strings.TrimSpace(string(out))
	if err != nil && !routeAlreadyExists(msg) {
		if required {
			return cmdErr(fmt.Sprintf("添加 utun 路由 %s %s 失败", kind, dest), out, err)
		}
		log.Warn("route add failed", "kind", kind, "dest", dest, "ifname", ifname, "err", err, "out", msg)
		return nil
	}
	*added = append(*added, utunRoute{kind: kind, dest: dest})
	return nil
}

func deleteUtunRoute(ifname string, rt utunRoute) error {
	args := []string{"-n", "delete", rt.kind, rt.dest}
	if ifname != "" {
		args = append(args, "-interface", ifname)
	}
	out, err := exec.Command(cmdPath("route"), args...).CombinedOutput()
	if err != nil {
		return cmdErr(fmt.Sprintf("删除路由 %s %s", rt.kind, rt.dest), out, err)
	}
	return nil
}

func routeAlreadyExists(out string) bool {
	s := strings.ToLower(out)
	return strings.Contains(s, "file exists") || strings.Contains(s, "route already in table")
}

func ipv4Netmask(bits int) string {
	m := net.CIDRMask(bits, 32)
	if len(m) != 4 {
		return "255.255.255.0"
	}
	return fmt.Sprintf("%d.%d.%d.%d", m[0], m[1], m[2], m[3])
}

func cmdPath(name string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	return "/sbin/" + name
}

func cmdErr(prefix string, out []byte, err error) error {
	msg := strings.TrimSpace(string(out))
	if msg == "" {
		return fmt.Errorf("%s: %w", prefix, err)
	}
	return fmt.Errorf("%s: %s (%w)", prefix, msg, err)
}

func utunAccessDenied(err error) error {
	msg := "创建 utun 虚拟网卡被拒绝：请使用 sudo 运行 v6lan；如果只是测试手机/PC 连通性，请点击界面「启用演练模式 (Dry-Run)」"
	if err == nil {
		return errors.New(msg)
	}
	return fmt.Errorf("%s (%w)", msg, err)
}
