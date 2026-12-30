//go:build !windows

package core

import "errors"

func GetNpcapInfo() NpcapInfo {
	return NpcapInfo{Available: false, Error: Tr("当前平台暂未启用 Npcap L2 原始帧绑定（仅 Windows）", "Npcap L2 raw frame binding is not enabled on this platform (Windows only)")}
}

func ListNetworkAdapters() ([]NetworkAdapter, error) {
	return nil, errors.New(Tr("当前平台暂不支持 Npcap 网卡枚举（仅 Windows）", "Npcap network adapter enumeration is not supported on this platform (Windows only)"))
}

func OpenL2(adapterName string, snaplen int, promisc bool, timeoutMs int, bpfFilter string) (L2Handle, error) {
	return nil, errors.New(Tr("当前平台暂不支持 Npcap L2 打开（仅 Windows）", "Opening Npcap L2 handles is not supported on this platform (Windows only)"))
}
