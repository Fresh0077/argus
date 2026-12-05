require 'sinatra'
require 'sequel'

DB = Sequel.sqlite('app.db')

get '/user' do
  name = params[:name]
  DB["SELECT * FROM users WHERE name = '#{name}'"].all.to_json
end
