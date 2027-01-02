{
  'targets': [
    {
      'target_name': 'fleet_home_pipes',
      'conditions': [
        ['OS=="win" and target_arch=="x64"', {
          'sources': ['compose-home-pipes.cc'],
          'libraries': ['Advapi32.lib', 'Rpcrt4.lib'],
          'msvs_settings': {
            'VCCLCompilerTool': {
              'AdditionalOptions': ['/std:c++17'],
              'ExceptionHandling': 1
            }
          }
        }, {
          'type': 'none'
        }]
      ]
    }
  ]
}
