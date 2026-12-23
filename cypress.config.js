module.exports = {
  e2e: {
    setupNodeEvents(on, config) {
      on('before:browser:launch', (browser, launchOptions) => {
        if (browser.family === 'chromium') {
          const features = 'HttpsUpgrades,HttpsFirstBalancedModeAutoEnable'
          const index = launchOptions.args.findIndex((arg) => arg.startsWith('--disable-features='))
          if (index === -1) {
            launchOptions.args.push(`--disable-features=${features}`)
          } else {
            launchOptions.args[index] = `${launchOptions.args[index]},${features}`
          }
        }
        if (browser.family === 'firefox') {
          launchOptions.preferences['dom.security.https_first'] = false
        }
        return launchOptions
      })
    },
    supportFile: false,
    defaultCommandTimeout: 15000,
    pageLoadTimeout: 60000
  },
};
