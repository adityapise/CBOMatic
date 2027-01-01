const fs = require('fs');
const { getDefaultConfig, mergeConfig } = require('@react-native/metro-config');

// INLINE=0 or 1 sets inline requires; without it the default of @react-native/metro-config stays.
const inline = process.env.INLINE;
const options = async () => ({ transform: { experimentalImportSupport: false, inlineRequires: inline === '1' } });
module.exports = mergeConfig(getDefaultConfig(__dirname), {
  maxWorkers: 1,
  transformer: inline === undefined ? {} : { getTransformOptions: options },
  serializer: {
    // react-native itself is not installed.
    getModulesRunBeforeMainModule: () => [],
    // The numbers Metro gives by default, and a list of them.
    createModuleIdFactory: () => {
      const ids = new Map();
      return path => {
        if (!ids.has(path)) {
          ids.set(path, ids.size);
          fs.appendFileSync(process.env.MODULES, ids.get(path) + ' ' + path.slice(__dirname.length + 1) + '\n');
        }
        return ids.get(path);
      };
    },
  },
});
