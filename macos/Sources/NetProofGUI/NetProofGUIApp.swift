import SwiftUI

@main
struct NetProofGUIApp: App {
    @StateObject private var model = HelperClientModel()

    var body: some Scene {
        WindowGroup("NetProof") {
            ContentView()
                .environmentObject(model)
        }
        .defaultSize(width: 1040, height: 720)
        .windowResizability(.contentMinSize)
        .commands {
            CommandGroup(replacing: .newItem) {}
            CommandGroup(after: .toolbar) {
                Button("Start Monitoring") { model.start() }
                    .keyboardShortcut("r", modifiers: [.command])
                Button("Stop Monitoring") { model.stop() }
                    .keyboardShortcut(".", modifiers: [.command])
                Button("Save Report...") { model.saveReport() }
                    .keyboardShortcut("s", modifiers: [.command])
            }
        }
    }
}
