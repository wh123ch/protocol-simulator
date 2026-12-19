package main

import (
	"embed"
	"log"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"

	"protosim/core"
	"protosim/core/bridge"
	_ "protosim/protocols/all"
)

//go:embed all:frontend/dist
var assets embed.FS

func main() {
	app := bridge.NewApp(core.RoleServer)

	err := wails.Run(&options.App{
		Title:     "协议模拟器 - 服务端 (ProtocolSim Server)",
		Width:     1360,
		Height:    860,
		MinWidth:  1080,
		MinHeight: 700,
		AssetServer: &assetserver.Options{
			Assets: assets,
		},
		BackgroundColour: &options.RGBA{R: 245, G: 247, B: 250, A: 1},
		OnStartup:        app.Startup,
		OnShutdown:       app.Shutdown,
		Bind: []any{
			app,
		},
		Windows: &windows.Options{
			WebviewIsTransparent: false,
			WindowIsTranslucent:  false,
			Theme:                windows.Light,
		},
	})
	if err != nil {
		log.Fatal(err)
	}
}
