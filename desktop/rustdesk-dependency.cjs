'use strict';
/* global module */
// Called by the native menu only. Neither the renderer nor the devices file
// supplies a program, command, URL, or update channel.
const { execFile } = require('node:child_process');
const path = require('node:path').win32;

const failure = () => new Error('RustDesk setup could not verify the Windows client.');

function setupCommand(devicesFile, env) {
  if (typeof devicesFile !== 'string' || !/^[A-Za-z]:\\[^\\/:][^:]*$/.test(devicesFile)
    || path.normalize(devicesFile) !== devicesFile || devicesFile.includes('\0') || /[\r\n"]/.test(devicesFile)
    || !/^[A-Za-z]:\\[^\\/:][^:]*$/.test(env.SystemRoot ?? '')) throw failure();

  const powershell = path.join(env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0');
  const helper = path.join(__dirname, '..', 'tools', 'setup-rustdesk.ps1');
  const args = ['-NoLogo', '-NoProfile', '-NonInteractive', '-File', helper, '-DevicesFile', devicesFile];
  const options = {
    windowsHide: true, shell: false, timeout: 115_000, maxBuffer: 4096, encoding: 'utf8',
    cwd: powershell,
    env: {
      SystemRoot: env.SystemRoot, WINDIR: env.SystemRoot, PATH: path.join(env.SystemRoot, 'System32'),
      PSModulePath: path.join(powershell, 'Modules'), ProgramFiles: env.ProgramFiles,
      TEMP: env.TEMP, TMP: env.TMP, USERPROFILE: env.USERPROFILE,
      LOCALAPPDATA: env.LOCALAPPDATA, APPDATA: env.APPDATA,
    },
  };
  return {
    command: path.join(powershell, 'powershell.exe'), args, options,
    client: path.join(path.dirname(devicesFile), 'Arxcovo-RustDesk', 'RustDesk.exe'),
  };
}

async function prepareManagedClient(devicesFile) {
  if (process.platform !== 'win32' || process.arch !== 'x64') throw failure();
  const { command, args, options, client } = setupCommand(devicesFile, process.env);
  return new Promise((resolve, reject) => {
    try {
      execFile(command, args, options, (error, stdout) => {
        // Drop any diagnostics that could include a private path.
        const status = stdout?.trim();
        if (error || !['verified', 'ready', 'offline'].includes(status)) return reject(failure());
        if (status === 'offline') console.warn('RustDesk update check failed. Using the verified installed copy.');
        resolve(client);
      });
    } catch {
      reject(failure());
    }
  });
}

module.exports = { prepareManagedClient, setupCommand };
