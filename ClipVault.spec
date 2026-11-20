# PyInstaller spec: one-file, windowed ClipVault.exe with the web UI bundled.
# Build:  pyinstaller --noconfirm --clean ClipVault.spec
a = Analysis(
    ['launcher.py'],
    pathex=['.'],
    datas=[('web', 'web')],
    hiddenimports=['server', 'vault', 'clipwin', 'pngutil', 'sensitive', 'storage', 'appserver'],
    excludes=['tkinter', 'unittest', 'pydoc', 'test', 'numpy'],
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, a.binaries, a.datas, [],
    name='ClipVault',
    console=False,
    icon='clipvault.ico',
    upx=False,
    version='version_info.txt',
)
