#define SDL_MAIN_HANDLED
// Tests SDL2 video init, WASAPI audio, and D3D11 hardware device inside an AppContainer.
// checker.py maps these exit codes to messages; keep _PROBE_EXIT_MESSAGES in step.
// The printed line is only for running the probe by hand.
#include <SDL.h>
#include <d3d11.h>
#include <dxgi.h>
#include <cstdio>
#include <iostream>

int main() {
    SDL_SetMainReady();

    if (SDL_Init(SDL_INIT_VIDEO | SDL_INIT_AUDIO) != 0) {
        std::cout << "FAIL: SDL_Init: " << SDL_GetError() << "\n";
        return 10;
    }

    SDL_Window* win = SDL_CreateWindow(
        "sdl2_d3d11_check",
        SDL_WINDOWPOS_UNDEFINED, SDL_WINDOWPOS_UNDEFINED,
        320, 240,
        SDL_WINDOW_SHOWN
    );
    if (!win) {
        std::cout << "FAIL: SDL_CreateWindow: " << SDL_GetError() << "\n";
        SDL_Quit();
        return 11;
    }

    // WASAPI shared-mode audio
    SDL_AudioSpec want{}, have{};
    want.freq     = 44100;
    want.format   = AUDIO_F32SYS;
    want.channels = 2;
    want.samples  = 512;
    SDL_AudioDeviceID audio = SDL_OpenAudioDevice(nullptr, 0, &want, &have, 0);
    if (!audio) {
        std::cout << "FAIL: SDL_OpenAudioDevice (WASAPI): " << SDL_GetError() << "\n";
        SDL_DestroyWindow(win);
        SDL_Quit();
        return 12;
    }
    SDL_CloseAudioDevice(audio);

    // D3D11 hardware device
    ID3D11Device*        device = nullptr;
    ID3D11DeviceContext* ctx    = nullptr;
    D3D_FEATURE_LEVEL    level  = {};
    HRESULT hr = D3D11CreateDevice(
        nullptr,
        D3D_DRIVER_TYPE_HARDWARE,
        nullptr, 0,
        nullptr, 0,
        D3D11_SDK_VERSION,
        &device, &level, &ctx
    );
    if (FAILED(hr)) {
        char buf[32];
        snprintf(buf, sizeof(buf), "0x%08lX", static_cast<unsigned long>(hr));
        std::cout << "FAIL: D3D11CreateDevice hr=" << buf << "\n";
        SDL_DestroyWindow(win);
        SDL_Quit();
        return 13;
    }

    IDXGIDevice*       dxgi_dev = nullptr;
    IDXGIAdapter*      adapter  = nullptr;
    IDXGIAdapter1*     adapter1 = nullptr;
    DXGI_ADAPTER_DESC1 desc{};

    hr = device->QueryInterface(__uuidof(IDXGIDevice), reinterpret_cast<void**>(&dxgi_dev));
    if (SUCCEEDED(hr)) hr = dxgi_dev->GetAdapter(&adapter);
    if (SUCCEEDED(hr)) hr = adapter->QueryInterface(__uuidof(IDXGIAdapter1), reinterpret_cast<void**>(&adapter1));
    if (SUCCEEDED(hr)) hr = adapter1->GetDesc1(&desc);

    if (adapter1) adapter1->Release();
    if (adapter)  adapter->Release();
    if (dxgi_dev) dxgi_dev->Release();
    if (ctx)      ctx->Release();
    if (device)   device->Release();
    SDL_DestroyWindow(win);
    SDL_Quit();

    if (FAILED(hr)) {
        std::cout << "FAIL: could not classify the D3D11 adapter, hr=0x"
                  << std::hex << static_cast<unsigned long>(hr) << "\n";
        return 15;
    }
    if (desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE) {
        std::cout << "FAIL: D3D11 adapter is software/WARP, GPU not accessible\n";
        return 14;
    }

    std::cout << "PASS: SDL2 init, WASAPI audio, and D3D11 hardware device all accessible\n";
    return 0;
}
